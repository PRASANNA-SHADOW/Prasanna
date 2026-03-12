"""FastAPI REST API for malware detection"""
import asyncio
import json
from concurrent.futures import ThreadPoolExecutor
from fastapi import FastAPI, HTTPException, File, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel
from typing import List, Optional
try:
    import numpy as np
    import pandas as pd
    NUMPY_AVAILABLE = True
except Exception as _err:
    # Allow the API to start even if NumPy/Pandas C-extensions are blocked by system policies.
    NUMPY_AVAILABLE = False
    np = None
    pd = None
    print(f"Warning: NumPy/Pandas import failed: {_err}")
from datetime import datetime
from backend.engine import DetectionEngine
from backend.utils.logger import setup_logger
from config.settings import settings
from backend.monitor import monitor_manager
from backend.network_analyzer import network_analyzer

logger = setup_logger(__name__)

# Initialize FastAPI app
app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="ML-Based SOC Malware Detection System"
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Allow all origins
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize detection engine
logger.info("Initializing Detection Engine...")
try:
    detection_engine = DetectionEngine()
    logger.info("[OK] Detection Engine initialized successfully")
except Exception as e:
    logger.error(f"Failed to initialize Detection Engine: {e}")
    detection_engine = None

# ── SSE broadcast infrastructure ─────────────────────────────────────────────
# Each connected /stream client gets its own asyncio.Queue.
# When /predict fires, every client queue receives the result dict.
connected_clients: List[asyncio.Queue] = []

# ── In-memory detection event log ─────────────────────────────────────────────
# Every call to /predict appends one entry regardless of URL deduplication.
# { "status": "malicious"|"normal", "url": str|None, "timestamp": str }
detection_events: List[dict] = []

async def _broadcast(data: dict) -> None:
    """Push a prediction event to all SSE-connected dashboard clients."""
    payload = json.dumps(data)
    dead: List[asyncio.Queue] = []
    for q in connected_clients:
        try:
            q.put_nowait(payload)
        except asyncio.QueueFull:
            dead.append(q)
    for q in dead:
        try:
            connected_clients.remove(q)
        except ValueError:
            pass
    if connected_clients:
        print(f"[STREAM] Broadcast to {len(connected_clients)} client(s): status={data.get('status')}")

# Pydantic models
class NetworkFeatures(BaseModel):
    """Network traffic features for prediction.
    When `url` is supplied the backend performs a direct threat-intel lookup
    (no ML features required).  When only `features` are supplied the ML
    model is used instead."""
    features: List[float] = []
    url: Optional[str] = None          # Optional: direct URL to check
    source_ip: str = "192.168.1.1"
    dest_ip: str   = "10.0.0.1"
    protocol: str  = "TCP"
    port: int      = 443

class DetectionResult(BaseModel):
    """Detection result — includes `status` (\"normal\" | \"malicious\") as
    the canonical single-source-of-truth field consumed by the frontend."""
    prediction: Optional[int]
    confidence: float
    label: str
    malware_probability: float
    # Canonical status field: \"malicious\" when label/confidence indicates a threat,
    # \"normal\" otherwise.  Frontend uses only this field to drive UI state.
    status: str
    timestamp: str
    source_ip: str
    dest_ip: str

class BatchPredictionRequest(BaseModel):
    """Batch prediction request"""
    data: List[NetworkFeatures]

class HealthStatus(BaseModel):
    """Health check response"""
    status: str
    model_loaded: bool
    timestamp: str

# Routes
@app.get("/health", response_model=HealthStatus)
async def health_check():
    """Health check endpoint"""
    return HealthStatus(
        status="healthy",
        model_loaded=detection_engine.is_ready if detection_engine else False,
        timestamp=datetime.now().isoformat()
    )


@app.get("/stream")
async def prediction_stream():
    """
    Server-Sent Events stream — dashboard subscribes here to receive
    real-time prediction events pushed by /predict (e.g. from the Chrome extension).

    EventSource protocol: each message is  `data: <json>\\n\\n`
    """
    client_queue: asyncio.Queue = asyncio.Queue(maxsize=100)
    connected_clients.append(client_queue)
    print(f"[STREAM] Client connected. Total clients: {len(connected_clients)}")

    async def event_generator():
        try:
            # Send a handshake so the browser knows the stream is live
            yield "data: {\"type\": \"connected\"}\n\n"
            while True:
                payload = await client_queue.get()
                yield f"data: {payload}\n\n"
        except asyncio.CancelledError:
            pass
        finally:
            try:
                connected_clients.remove(client_queue)
            except ValueError:
                pass
            print(f"[STREAM] Client disconnected. Remaining: {len(connected_clients)}")

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )

@app.post("/predict", response_model=DetectionResult)
async def predict(request: NetworkFeatures):
    """
    Make a single prediction on network features or check a URL.

    Example:
    ```json
    {
        "url": "http://testphp.vulnweb.com",
        "source_ip": "192.168.1.1",
        "dest_ip": "10.0.0.1"
    }
    ```
    """
    print(f"[PREDICT] Received POST /predict | url={request.url!r} | features_len={len(request.features)}")
    print(f"[PREDICT] Raw payload → url='{request.url}'  source_ip='{request.source_ip}'  dest_ip='{request.dest_ip}'")

    # ── PATH A: URL-based direct threat-intel check (no ML engine required) ──
    if request.url:
        from backend.threat_intel import threat_intel as _ti
        raw_url = request.url.strip()
        print(f"[PREDICT] URL-mode: checking '{raw_url}'")
        logger.info(f"[PREDICT] URL-mode: checking '{raw_url}'")

        try:
            url_result = _ti.check_url_reputation(raw_url)
            is_mal     = url_result.get("is_malicious", False)
            status_str = "malicious" if is_mal else "normal"
            conf       = float(url_result.get("confidence", 0.9 if is_mal else 0.1))
            label      = url_result.get("threat_type", "Malware") if is_mal else "Benign"
            mal_prob   = conf if is_mal else 1.0 - conf

            print(f"[PREDICT] URL result: status={status_str} threat={label} conf={conf:.3f}")
            logger.info(f"[PREDICT] URL result: status={status_str} threat={label} conf={conf:.3f}")

            detection_result = DetectionResult(
                prediction  = 1 if is_mal else 0,
                confidence  = conf,
                label       = label,
                malware_probability = mal_prob,
                status      = status_str,
                timestamp   = datetime.now().isoformat(),
                source_ip   = request.source_ip,
                dest_ip     = request.dest_ip,
            )
            # Record event (every visit counts — no dedup)
            detection_events.append({
                "status":    status_str,
                "url":       raw_url,
                "timestamp": detection_result.timestamp,
            })
            print(f"[STATS] events={len(detection_events)} malicious={sum(1 for e in detection_events if e['status']=='malicious')}")

            # Broadcast to all SSE clients (dashboard)
            asyncio.create_task(_broadcast({
                "type":               "prediction",
                "url":                raw_url,
                "status":             status_str,
                "label":              label,
                "confidence":         conf,
                "malware_probability": mal_prob,
                "source_ip":          request.source_ip,
                "dest_ip":            request.dest_ip,
                "timestamp":          detection_result.timestamp,
            }))
            return detection_result
        except Exception as e:
            logger.error(f"[PREDICT] URL check error: {e}")
            print(f"[PREDICT] URL check error: {e}")
            raise HTTPException(status_code=500, detail=str(e))

    # ── PATH B: ML feature-vector prediction ────────────────────────────────
    if not request.features:
        raise HTTPException(status_code=400, detail="Provide either 'url' or 'features'")

    # Only require ML engine for feature-vector path
    if not detection_engine or not detection_engine.is_ready:
        print("[PREDICT] Detection engine not ready — cannot run ML prediction")
        raise HTTPException(status_code=503, detail="Detection engine not ready")

    try:
        print(f"[PREDICT] Feature-mode: {len(request.features)} features from {request.source_ip} → {request.dest_ip}")
        logger.info(f"[PREDICT] Feature-mode: features={request.features}")

        result = detection_engine.predict(request.features)

        if "error" in result:
            print(f"[PREDICT] Engine error: {result['error']}")
            raise HTTPException(status_code=400, detail=result["error"])

        label_lower  = str(result.get("label", "")).lower()
        mal_prob     = float(result.get("malware_probability", 0))
        is_malicious = "mal" in label_lower or mal_prob > 0.5
        status_str   = "malicious" if is_malicious else "normal"

        print(f"[PREDICT] Feature result: label={result.get('label')} conf={result.get('confidence'):.3f} status={status_str}")
        logger.info(f"[PREDICT] Feature result: status={status_str} mal_prob={mal_prob:.3f}")

        detection_result = DetectionResult(
            prediction  = result["prediction"],
            confidence  = result["confidence"],
            label       = result["label"],
            malware_probability = mal_prob,
            status      = status_str,
            timestamp   = datetime.now().isoformat(),
            source_ip   = request.source_ip,
            dest_ip     = request.dest_ip,
        )
        # Record event (every hit counts — no dedup)
        detection_events.append({
            "status":    status_str,
            "url":       None,
            "timestamp": detection_result.timestamp,
        })
        print(f"[STATS] events={len(detection_events)} malicious={sum(1 for e in detection_events if e['status']=='malicious')}")

        # Broadcast to all SSE clients (dashboard)
        asyncio.create_task(_broadcast({
            "type":               "prediction",
            "url":                None,
            "status":             status_str,
            "label":              result["label"],
            "confidence":         result["confidence"],
            "malware_probability": mal_prob,
            "source_ip":          request.source_ip,
            "dest_ip":            request.dest_ip,
            "timestamp":          detection_result.timestamp,
        }))
        return detection_result
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"[PREDICT] Feature prediction error: {e}")
        print(f"[PREDICT] Feature prediction error: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/stats")
async def get_stats():
    """
    Return aggregate detection counters.
    Every /predict call adds one event regardless of URL deduplication.

    Response:
    {
        "malicious_count": int,
        "benign_count":    int,
        "total":           int,
        "last_status":     "malicious" | "normal" | null
    }
    """
    malicious_count = sum(1 for e in detection_events if e["status"] == "malicious")
    benign_count    = len(detection_events) - malicious_count
    last_status     = detection_events[-1]["status"] if detection_events else None

    print(f"[STATS] GET /stats | malicious={malicious_count} benign={benign_count} total={len(detection_events)} last={last_status}")

    return {
        "malicious_count": malicious_count,
        "benign_count":    benign_count,
        "total":           len(detection_events),
        "last_status":     last_status,
    }


@app.post("/batch_predict")
async def batch_predict(request: BatchPredictionRequest):
    """Make batch predictions on multiple samples"""
    if not detection_engine or not detection_engine.is_ready:
        raise HTTPException(status_code=503, detail="Detection engine not ready")
    
    try:
        results = []
        for item in request.data:
            result = detection_engine.predict(item.features)
            results.append({
                **result,
                "timestamp": datetime.now().isoformat(),
                "source_ip": item.source_ip,
                "dest_ip": item.dest_ip
            })
        return {"results": results, "count": len(results)}
    except Exception as e:
        logger.error(f"Batch prediction error: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/status")
async def get_status():
    """Get system status"""
    return {
        "status": "operational",
        "engine_ready": detection_engine.is_ready if detection_engine else False,
        "timestamp": datetime.now().isoformat(),
        "app_name": settings.APP_NAME,
        "app_version": settings.APP_VERSION
    }


@app.post('/monitor/start')
async def start_monitor(payload: dict):
    """Start server-side monitoring for a target

    Expects JSON: {"target": "example.com", "port": 443, "interval": 2}
    """
    target = payload.get('target')
    port = int(payload.get('port', 443))
    interval = float(payload.get('interval', 2.0))
    if not target:
        raise HTTPException(status_code=400, detail='Missing target')

    # Attach detection engine if available
    if detection_engine:
        monitor_manager.engine = detection_engine

    logger.info(f"[MONITOR] Starting monitor for {target}:{port}")
    started = monitor_manager.start_monitor(target=target, port=port, interval=interval)
    if not started:
        raise HTTPException(status_code=409, detail='Monitor already running for this target')
    
    logger.info(f"[MONITOR] Monitor started successfully for {target}:{port}")
    return JSONResponse({"status": "started", "target": f"{target}:{port}", "message": f"Monitoring {target}:{port} for threats"})



@app.get('/scan/system')
async def scan_system_threats(browsers_only: bool = False):
    """Scan the system for REAL threats in a thread so blocking requests don't freeze the event loop"""
    try:
        loop = asyncio.get_event_loop()
        results = await loop.run_in_executor(
            None,
            lambda: network_analyzer.scan_system(exclude_self=True, browsers_only=browsers_only)
        )
        return JSONResponse(results)
    except Exception as e:
        logger.error(f"System scan failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))



@app.get('/connections')
async def get_active_connections():
    """Get all active network connections"""
    try:
        connections = network_analyzer.get_active_connections()
        return JSONResponse({
            'connections': connections,
            'count': len(connections)
        })
    except Exception as e:
        logger.error(f"Failed to get connections: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get('/processes/suspicious')
async def get_suspicious_processes():
    """Get suspicious processes running on system"""
    try:
        suspicious = network_analyzer.get_suspicious_processes()
        return JSONResponse({
            'suspicious': suspicious,
            'count': len(suspicious)
        })
    except Exception as e:
        logger.error(f"Failed to get processes: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post('/monitor/stop')
async def stop_monitor(payload: dict):
    target = payload.get('target')
    port = int(payload.get('port', 443))
    if not target:
        raise HTTPException(status_code=400, detail='Missing target')

    stopped = monitor_manager.stop_monitor(target=target, port=port)
    if not stopped:
        raise HTTPException(status_code=404, detail='No active monitor for this target')
    return JSONResponse({"status": "stopped", "target": f"{target}:{port}"})


@app.get('/monitor/status')
async def monitor_status():
    return JSONResponse(monitor_manager.status())

@app.get("/features/importance")
async def get_feature_importance():
    """Get feature importance from the model"""
    if not detection_engine or not detection_engine.is_ready:
        raise HTTPException(status_code=503, detail="Detection engine not ready")
    
    importances = detection_engine.get_feature_importance()
    return {"feature_importance": importances}

@app.post("/upload")
async def upload_data(file: UploadFile = File(...)):
    """Upload CSV data for batch analysis"""
    if not detection_engine or not detection_engine.is_ready:
        raise HTTPException(status_code=503, detail="Detection engine not ready")

    if not NUMPY_AVAILABLE or pd is None:
        raise HTTPException(status_code=503, detail="Pandas/NumPy not available in this environment")

    try:
        import io
        contents = await file.read()
        df = pd.read_csv(io.StringIO(contents.decode()))
        
        # Assuming last column is the features or specific columns
        results = []
        for idx, row in df.iterrows():
            features = row.drop(['source_ip', 'dest_ip'], errors='ignore').values.tolist()
            result = detection_engine.predict(features)
            results.append(result)
        
        return {"results": results, "total": len(results)}
    except Exception as e:
        logger.error(f"File upload error: {e}")
        raise HTTPException(status_code=400, detail=str(e))

@app.post("/check-url")
async def check_url(payload: dict):
    """Check if a URL is malicious using threat intelligence
    
    Expected JSON:
    {
        "url": "https://example.com/path",
        "domain": "example.com"  (optional, will be extracted from URL)
    }
    """
    from backend.threat_intel import threat_intel
    
    url = payload.get('url', '')
    domain = payload.get('domain', '')
    
    if not url and not domain:
        raise HTTPException(status_code=400, detail="Missing url or domain parameter")
    
    if not domain:
        try:
            domain = url.split('://')[1].split('/')[0] if '://' in url else url
        except:
            domain = url
    
    logger.info(f"[CHECK-URL] Checking {url}")
    
    try:
        # Check URL reputation against threat databases
        result = threat_intel.check_url_reputation(url)
        
        # Also run comprehensive check for additional intelligence
        comprehensive = threat_intel.comprehensive_check(domain)
        
        is_malicious = result['is_malicious'] or comprehensive['overall_risk'] in ['HIGH', 'MEDIUM']
        
        return {
            "url": url,
            "domain": domain,
            "is_malicious": is_malicious,
            "threat_type": result.get('threat_type', 'unknown'),
            "confidence": result.get('confidence', 0),
            "source": result.get('source', 'unknown'),
            "details": result.get('details', ''),
            "overall_risk": comprehensive.get('overall_risk', 'unknown'),
            "timestamp": datetime.now().isoformat()
        }
    except Exception as e:
        logger.error(f"URL check failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/")
async def root():
    """Root endpoint"""
    return {
        "message": "ML-Based SOC Malware Detection API",
        "version": settings.APP_VERSION,
        "docs": "/docs",
        "health": "/health"
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=settings.API_HOST, port=settings.API_PORT)
