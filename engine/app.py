import os
from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel
from engine.gateway import ProductionGatewayEngine
from engine.remediator import CodeRemediator

app = FastAPI(
    title="AI Code Forensics and Security Gateway Engine API",
    description="Production-grade AST-based static scanning and remediation API wrapping the security enforcement engine.",
    version="1.1.0"
)

# Initialize scanner and remediator
engine = ProductionGatewayEngine()
remediator = CodeRemediator()

class ScanRequest(BaseModel):
    filename: str
    source_code: str

@app.post("/api/v1/scan")
async def scan_code(payload: ScanRequest):
    try:
        report = engine.analyze_source(payload.source_code, payload.filename)
        return report
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Internal scan failure: {str(e)}")

@app.post("/api/v1/fix")
async def fix_code(payload: ScanRequest):
    try:
        report = engine.analyze_source(payload.source_code, payload.filename)
        if report.get("status") == "REJECTED":
            fixed_code = remediator.remediate(payload.source_code, report.get("findings", []))
            # Verify fixed code
            fixed_report = engine.analyze_source(fixed_code, payload.filename)
            return {
                "filename": payload.filename,
                "status": fixed_report.get("status"),
                "original_findings_count": len(report.get("findings", [])),
                "fixed_findings_count": len(fixed_report.get("findings", [])),
                "fixed_code": fixed_code,
                "fixed_findings": fixed_report.get("findings", [])
            }
        else:
            return {
                "filename": payload.filename,
                "status": "PASSED",
                "original_findings_count": 0,
                "fixed_findings_count": 0,
                "fixed_code": payload.source_code,
                "fixed_findings": []
            }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Internal remediation failure: {str(e)}")

@app.get("/api/v1/rules")
async def get_rules():
    return {"banned_calls": engine.banned_calls}

@app.get("/health")
async def health_check():
    return {"status": "healthy"}

# Mount the static files folder to serve the web dashboard
static_dir = os.path.join(os.path.dirname(__file__), "static")
if os.path.exists(static_dir):
    @app.get("/")
    async def serve_index():
        return FileResponse(os.path.join(static_dir, "index.html"))

    app.mount("/", StaticFiles(directory=static_dir), name="static")
