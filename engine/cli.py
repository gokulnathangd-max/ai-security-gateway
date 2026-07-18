import os
import sys
import json
import argparse
from engine.gateway import ProductionGatewayEngine

def generate_sarif(scan_reports: list) -> dict:
    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AI-Forensics-Security-Gateway",
                        "version": "1.0.0",
                        "rules": [
                          {"id": "CWE-94", "name": "Remote Code Execution (eval/exec)"},
                          {"id": "CWE-89", "name": "SQL Injection"},
                          {"id": "CWE-22", "name": "Path Traversal"},
                          {"id": "CWE-78", "name": "OS Command Injection"},
                          {"id": "CWE-502", "name": "Deserialization of Untrusted Data"}
                        ]
                    }
                },
                "results": []
            }
        ]
    }
    
    for report in scan_reports:
        for finding in report.get("findings", []):
            result = {
                "ruleId": finding.get("cwe"),
                "message": {
                    "text": finding.get("message")
                },
                "level": "error" if finding.get("severity") in ("CRITICAL", "HIGH") else "warning",
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": report.get("filename")
                            },
                            "region": {
                                "startLine": finding.get("line") or 1
                            }
                        }
                    }
                ]
            }
            sarif["runs"][0]["results"].append(result)
            
    return sarif

def main():
    parser = argparse.ArgumentParser(description="AI Code Forensics and Security Gateway CLI Runner")
    parser.add_argument("--path", required=True, help="Path to a Python file or a folder of Python files to scan")
    parser.add_argument("--rules", default="rules/rules_config.json", help="Path to JSON custom rules config")
    parser.add_argument("--sarif", help="Output path for the generated SARIF JSON report")
    
    args = parser.parse_args()
    
    engine = ProductionGatewayEngine(rules_path=args.rules)
    reports = []
    
    # Identify target files
    target_files = []
    if os.path.isfile(args.path):
        target_files.append(args.path)
    elif os.path.isdir(args.path):
        for root, _, files in os.walk(args.path):
            for file in files:
                if file.endswith(".py"):
                    target_files.append(os.path.join(root, file))
    else:
        print(f"Error: Path '{args.path}' does not exist.")
        sys.exit(1)
        
    print(f"Scanning {len(target_files)} target file(s)...")
    
    rejected_count = 0
    total_findings = 0
    
    # Scan files
    for filepath in target_files:
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                content = f.read()
            report = engine.analyze_source(content, filename=filepath)
            reports.append(report)
            
            if report["status"] == "REJECTED":
                rejected_count += 1
                total_findings += len(report["findings"])
        except Exception as e:
            print(f"Failed to scan {filepath}: {e}")
            
    # Print pretty reports
    print("\n" + "="*80)
    print(f"{'FILEPATH':<45} | {'STATUS':<10} | {'CONFIDENCE':<10} | {'FINDINGS':<8}")
    print("="*80)
    
    for r in reports:
        print(f"{r['filename'][:45]:<45} | {r['status']:<10} | {r['ai_confidence_score']:<10.4f} | {len(r['findings']):<8}")
        for finding in r.get("findings", []):
            print(f"  --> Line {finding.get('line')}: [{finding.get('cwe')}] ({finding.get('severity')}) - {finding.get('message')}")
            
    print("="*80)
    print(f"Summary: {len(reports)} files scanned. {rejected_count} REJECTED. {total_findings} security flaws found.")
    
    # Export SARIF
    if args.sarif:
        try:
            sarif_data = generate_sarif(reports)
            with open(args.sarif, "w", encoding="utf-8") as sf:
                json.dump(sarif_data, sf, indent=2)
            print(f"SARIF report successfully saved to: {args.sarif}")
        except Exception as e:
            print(f"Error generating SARIF report: {e}")
            
    # Exit with failure if any files are REJECTED with high/critical security status
    if rejected_count > 0:
        print("Security Gateway enforcement check FAILED.")
        sys.exit(1)
    else:
        print("Security Gateway enforcement check PASSED.")
        sys.exit(0)

if __name__ == "__main__":
    main()
