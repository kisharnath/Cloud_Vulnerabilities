# main.py

import os
import json
import logging
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from dotenv import load_dotenv
from openai import OpenAI

# MCP Framework
from mcp_base import mcp_registry, ScanResult, Severity

# Plugins (your filenames must match these imports)
from mcp_aws_plugin import AWSPlugin
from mcp_gcp_plugin import GCPPlugin
from mcp_openai_plugin import OpenAIPlugin

# AI Engine
from ai_recommender import AIRecommendationEngine

# DB Layer
from database import (
    create_scan_record,
    store_resource,
    store_finding,
    get_scan_report,
    get_multi_cloud_summary,
    DB_CONN,
)

load_dotenv()

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("mcp_scanner")


# ============================================================
# FASTAPI APP
# ============================================================

app = FastAPI(
    title="Multi-Cloud MCP Security Scanner",
    description="CSPM-style scanner with AI-powered recommendations",
    version="2.0.0"
)

# OpenAI Client for orchestrator logic
orchestrator_client = OpenAI(api_key=os.getenv("OPENAI_API_KEY"))
ai_engine = AIRecommendationEngine(api_key=os.getenv("OPENAI_API_KEY"))


# ============================================================
# REGISTER PLUGINS
# ============================================================

def initialize_plugins():
    """Register AWS, GCP, OpenAI MCP plugins"""

    # AWS
    try:
        aws_plugin = AWSPlugin({
            "access_key_id": os.getenv("AWS_ACCESS_KEY_ID"),
            "secret_access_key": os.getenv("AWS_SECRET_ACCESS_KEY"),
            "region": os.getenv("AWS_REGION", "us-east-1")
        })
        mcp_registry.register("aws", aws_plugin)
        logger.info("✓ AWS Plugin registered")
    except Exception as e:
        logger.warning(f"⚠ AWS Plugin failed: {e}")

    # GCP
    try:
        gcp_plugin = GCPPlugin({
            "service_account_json": os.getenv("GCP_SERVICE_ACCOUNT_JSON"),
            "project_id": os.getenv("GCP_PROJECT_ID"),
        })
        mcp_registry.register("gcp", gcp_plugin)
        logger.info("✓ GCP Plugin registered")
    except Exception as e:
        logger.warning(f"⚠ GCP Plugin failed: {e}")

    # OpenAI
    try:
        openai_plugin = OpenAIPlugin({
            "api_key": os.getenv("OPENAI_API_KEY"),
            "org_id": os.getenv("OPENAI_ORG_ID")
        })
        mcp_registry.register("openai", openai_plugin)
        logger.info("✓ OpenAI Plugin registered")
    except Exception as e:
        logger.warning(f"⚠ OpenAI Plugin failed: {e}")


initialize_plugins()


# ============================================================
# REQUEST MODELS
# ============================================================

class ScanRequest(BaseModel):
    message: str


class MultiCloudScanRequest(BaseModel):
    providers: list[str]
    account_ids: dict[str, str] = {}


# ============================================================
# API ROUTES
# ============================================================

@app.get("/")
async def root():
    return {
        "service": "Multi-Cloud MCP Security Scanner",
        "version": "2.0.0",
        "registered_providers": mcp_registry.list_providers(),
        "features": [
            "MCP Plugins",
            "Real Cloud Resource Scanning",
            "AI Recommendations",
            "Security Dashboard",
            "Compliance Mapping"
        ]
    }


# ------------------------------------------------------------
# AI-ORCHESTRATED MULTI-CLOUD SCAN
# ------------------------------------------------------------
@app.post("/scan")
async def intelligent_scan(request: ScanRequest):
    logger.info(f"Scan message received: {request.message}")

    # Step 1: LLM decides scan plan
    try:
        response = orchestrator_client.chat.completions.create(
            model="gpt-4o-mini",
            messages=[
                {
                    "role": "system",
                    "content": (
                        "You are a security orchestration AI. Extract cloud providers.\n"
                        "Output ONLY JSON:\n"
                        "{\"providers\": [\"aws\", \"gcp\"], \"account_ids\": {\"aws\": \"acc\"}}"
                    )
                },
                {"role": "user", "content": request.message}
            ],
            temperature=0.1
        )

        plan_raw = response.choices[0].message.content.strip()

        # Strip markdown
        if plan_raw.startswith("```"):
            plan_raw = plan_raw.split("```")[1].strip()

        plan = json.loads(plan_raw)
    except Exception as e:
        logger.error(f"LLM error: {e}")
        plan = {"providers": ["aws"], "account_ids": {"aws": "default"}}

    providers = plan.get("providers", ["aws"])
    account_ids = plan.get("account_ids", {})

    scan_results = []
    stored_ids = []

    # Step 2: Run provider scans
    for provider in providers:
        try:
            account_id = account_ids.get(provider, "default")
            result = await mcp_registry.scan(provider, account_id)
            scan_results.append(result)

            scan_id = await store_scan_result(result)
            stored_ids.append(scan_id)

            logger.info(f"✓ {provider.upper()} scan finished")
        except Exception as e:
            logger.error(f"Scan failed for {provider}: {e}")

    # Step 3: AI risk analysis
    try:
        ai_analysis = await ai_engine.analyze_scan_results(scan_results)
    except Exception as e:
        logger.error(f"AI analysis failed: {e}")
        ai_analysis = {"error": "AI unavailable"}

    return {
        "status": "completed",
        "scan_ids": stored_ids,
        "providers_scanned": providers,
        "total_resources": sum(len(r.resources) for r in scan_results),
        "total_findings": sum(len(r.findings) for r in scan_results),
        "ai_analysis": ai_analysis.get("ai_analysis", ""),
        "remediation_plan": ai_analysis.get("remediation_plan", {}),
        "executive_summary": ai_analysis.get("executive_summary", {})
    }


# ------------------------------------------------------------
# DIRECT MULTI-CLOUD SCAN
# ------------------------------------------------------------
@app.post("/scan/multi-cloud")
async def multi_cloud_scan(request: MultiCloudScanRequest):

    scan_results = []
    stored_ids = []

    for provider in request.providers:
        try:
            account_id = request.account_ids.get(provider, "default")
            result = await mcp_registry.scan(provider, account_id)
            scan_results.append(result)

            scan_id = await store_scan_result(result)
            stored_ids.append(scan_id)
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"{provider} scan failed: {e}")

    ai_analysis = await ai_engine.analyze_scan_results(scan_results)

    return {
        "status": "completed",
        "scan_ids": stored_ids,
        "scan_results": [
            {
                "provider": r.provider,
                "resources": len(r.resources),
                "findings": len(r.findings),
                "duration": r.scan_duration
            }
            for r in scan_results
        ],
        "ai_analysis": ai_analysis
    }


# ------------------------------------------------------------
# REPORTS
# ------------------------------------------------------------

@app.get("/report/{scan_id}")
async def get_report(scan_id: int):
    rows = get_scan_report(scan_id)

    findings = [
        {
            "resource_id": r[0],
            "resource_name": r[1],
            "cloud": r[2],
            "type": r[3],
            "public": r[4],
            "severity": r[5],
            "description": r[6]
        }
        for r in rows if r[5]
    ]

    return {
        "scan_id": scan_id,
        "total_resources": len(rows),
        "total_findings": len(findings),
        "findings": findings
    }


# ------------------------------------------------------------
# DASHBOARD
# ------------------------------------------------------------
@app.get("/posture/dashboard")
async def posture_dashboard():
    summary = get_multi_cloud_summary()

    dashboard = {
        "clouds": [],
        "total_resources": 0,
        "total_findings": 0,
        "public_resources": 0
    }

    for provider, res, find, public in summary:
        dashboard["clouds"].append({
            "provider": provider,
            "resources": res,
            "findings": find,
            "public": public
        })
        dashboard["total_resources"] += res
        dashboard["total_findings"] += find
        dashboard["public_resources"] += public

    # Security Score
    if dashboard["total_resources"]:
        risk_ratio = dashboard["total_findings"] / dashboard["total_resources"]
        score = max(0, 100 - (risk_ratio * 100))
    else:
        score = 100

    dashboard["security_score"] = round(score, 2)
    return dashboard


@app.get("/providers")
async def list_providers():
    return {
        "registered_providers": mcp_registry.list_providers(),
        "total": len(mcp_registry.list_providers())
    }


# ------------------------------------------------------------
# STORE SCAN RESULT
# ------------------------------------------------------------
async def store_scan_result(result: ScanResult) -> int:
    scan_id = create_scan_record(result.account_id, result.provider)

    # Store resources
    for r in result.resources:
        store_resource(scan_id, result.provider, r.resource_type, r.name, r.config, r.is_public)

    # Store findings
    for f in result.findings:
        cur = DB_CONN.cursor()
        cur.execute(
            "SELECT id FROM resources WHERE scan_id=%s AND name=%s LIMIT 1",
            (scan_id, f.resource.name)
        )
        row = cur.fetchone()
        cur.close()

        if row:
            resource_id = row[0]
            store_finding(
                scan_id,
                resource_id,
                f.severity.value,
                f"{f.issue}: {f.description}",
                result.provider
            )

    logger.info(f"Stored scan {scan_id}")
    return scan_id


# ============================================================
# UVICORN ENTRYPOINT
# ============================================================

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
