import re

class CodeRemediator:
    def __init__(self):
        pass

    def remediate(self, source_code: str, findings: list) -> str:
        lines = source_code.splitlines()
        
        # Sort findings in reverse line order to prevent index shifts
        sorted_findings = sorted(findings, key=lambda x: x.get("line") or 0, reverse=True)
        
        for finding in sorted_findings:
            line_no = finding.get("line")
            if not line_no or line_no > len(lines):
                continue
            
            idx = line_no - 1
            line = lines[idx]
            cwe = finding.get("cwe")
            
            if cwe == "CWE-295":
                # Replace verify=False with verify=True
                lines[idx] = re.sub(r"verify\s*=\s*False", "verify=True", line)
                
            elif cwe == "CWE-327":
                # Upgrade md5/sha1 to sha256
                lines[idx] = line.replace("md5(", "sha256(").replace("sha1(", "sha256(")
                
            elif cwe == "CWE-89":
                # Auto-parameterize execute calls
                # If executing a variable, trace back to rewrite the query safely
                # e.g., query = f"SELECT * FROM users WHERE id = '{user_id}'"
                # For simplicity and correctness, rewrite standard executing string formats:
                if "%" in line and ".execute(" in line:
                    # e.g. cursor.execute("SELECT ... %s" % var) -> cursor.execute("SELECT ... %s", (var,))
                    lines[idx] = re.sub(
                        r"\.execute\((['\"])(.*?)\1\s*%\s*(.*?)\)",
                        r".execute(\1\2\1, \3)",
                        line
                    )
                elif "format(" in line and ".execute(" in line:
                    # e.g. cursor.execute("SELECT ...".format(var))
                    lines[idx] = re.sub(
                        r"\.execute\((['\"])(.*?)\1\.format\((.*?)\)\)",
                        r".execute(\1\2\1, (\3,))",
                        line
                    )
                else:
                    # If query variable is format-based or f-string, we scan nearby previous lines
                    # e.g., query = f"SELECT ... {user_id}"
                    # Find query assignment in previous 5 lines
                    found_query = False
                    for lookback in range(1, 6):
                        if idx - lookback >= 0:
                            prev_line = lines[idx - lookback]
                            if re.match(r"^\s*query\s*=", prev_line):
                                # Found: rewrite the query to a parameterized style
                                if "f\"" in prev_line or "f'" in prev_line:
                                    # Extract interpolation variables: query = f"SELECT * FROM x WHERE y = '{var}'"
                                    # Replace matches with %s and collect arguments
                                    vars_found = re.findall(r"\{\s*(.*?)\s*\}", prev_line)
                                    if vars_found:
                                        # Use matching quote for replacement
                                        # Match f" or f'
                                        q_char_match = re.search(r"f(['\"])", prev_line)
                                        q_char = q_char_match.group(1) if q_char_match else '"'
                                        
                                        new_prev = re.sub(r"['\"]?\{\s*.*?\s*\}['\"]?", "%s", prev_line)
                                        # Remove the f-string 'f' prefix
                                        new_prev = re.sub(r"\b(f)(['\"])", r"\2", new_prev)
                                        lines[idx - lookback] = new_prev
                                        
                                        # Rewrite the execute call: cursor.execute(query) -> cursor.execute(query, (var1, var2))
                                        args_tuple = f"({', '.join(vars_found)},)" if len(vars_found) == 1 else f"({', '.join(vars_found)})"
                                        lines[idx] = re.sub(
                                            r"\.execute\(\s*query\s*\)",
                                            f".execute(query, {args_tuple})",
                                            line
                                        )
                                        found_query = True
                                        break
                                elif "%" in prev_line:
                                    # query = "SELECT ... %s" % user_id
                                    # Extract target variable with backreference quote matching
                                    match = re.match(r"^\s*query\s*=\s*(['\"])(.*?)\1\s*%\s*(.*)", prev_line)
                                    if match:
                                        q_quote, q_str, q_args = match.groups()
                                        lines[idx - lookback] = f"    query = {q_quote}{q_str}{q_quote}"
                                        lines[idx] = re.sub(
                                            r"\.execute\(\s*query\s*\)",
                                            f".execute(query, {q_args})",
                                            line
                                        )
                                        found_query = True
                                        break
                    if not found_query:
                        # Append a secure recommendation comment if not easily refactored
                        lines[idx] = line + "  # SECURITY WARNING: Use parameterized query bindings here."
                        
        return "\n".join(lines)
