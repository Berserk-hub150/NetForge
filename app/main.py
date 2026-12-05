import asyncio
from pathlib import Path
import json
from fastapi import FastAPI,HTTPException,Request,UploadFile,File
from fastapi.responses import FileResponse,Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel,Field
from .engine import run,allowed_networks
from .pcap import analyze,recover_http
from . import intel

ROOT=Path(__file__).parent
CATALOG=json.loads((ROOT/"catalog.json").read_text())
TOOLS={t["id"]:t for t in CATALOG}
app=FastAPI(title="NetForge",version="0.1.0")
app.mount("/static",StaticFiles(directory=ROOT/"static"),name="static")
gate=asyncio.Semaphore(2)

@app.middleware("http")
async def local_guard(request:Request,call_next):
    if request.url.hostname not in {"localhost","127.0.0.1","::1","testserver"}:
        return Response("Invalid host",status_code=403)
    origin=request.headers.get("origin")
    if origin and origin!=str(request.base_url).rstrip("/"):
        return Response("Cross-origin request rejected",status_code=403)
    if request.method=="POST" and request.headers.get("x-netforge")!="1":
        return Response("Missing local application header",status_code=403)
    response=await call_next(request)
    response.headers["Cache-Control"]="no-store"
    response.headers["X-Content-Type-Options"]="nosniff"
    response.headers["Content-Security-Policy"]="default-src 'self'; style-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'"
    return response

class Options(BaseModel):
    options:dict[str,str]=Field(default_factory=dict)

@app.get("/")
async def home():return FileResponse(ROOT/"static"/"index.html")

@app.get("/api/tools")
async def tools():return CATALOG

@app.get("/api/scope")
async def scope():return {"networks":[str(n) for n in allowed_networks()],"perspective":"NetForge server"}

@app.post("/api/run/{tool}")
async def execute(tool:str,body:Options):
    if tool not in TOOLS or tool in {"pcap","speed","http-objects"}:
        raise HTTPException(404,"Unknown tool")
    fields={f["key"]:f["value"] for f in TOOLS[tool]["fields"]}
    if not set(body.options)<=set(fields) or any(len(v)>(20000 if tool=='ai-diagnose' else 1024) for v in body.options.values()):
        raise HTTPException(400,"Invalid options")
    try:
        async with gate:
            return await asyncio.to_thread(intel.run if tool in intel.IDS else run,tool,{**fields,**body.options})
    except (ValueError,KeyError) as e:
        raise HTTPException(400,str(e)) from e
    except Exception as e:
        raise HTTPException(422,"Diagnostic failed: "+type(e).__name__) from e

@app.post("/api/pcap")
async def pcap(file:UploadFile=File(...)):
    try:
        data=await file.read(25*1024*1024+1)
        if not data or len(data)>25*1024*1024:
            raise HTTPException(400,"PCAP limit is 25 MB")
        async with gate:
            return await asyncio.to_thread(analyze,data)
    except HTTPException:raise
    except Exception as e:raise HTTPException(422,"Invalid capture or TShark processing failed") from e
    finally:await file.close()

@app.get("/api/speed")
async def speed():
    return Response(b"\0"*(4*1024*1024),media_type="application/octet-stream")

@app.post("/api/speed")
async def upload_speed(request:Request):
    total=0
    async for chunk in request.stream():
        total+=len(chunk)
        if total>4*1024*1024:raise HTTPException(413,"Upload exceeds 4 MB")
    return {"bytes":total}

@app.post("/api/http-objects")
async def http_objects(file:UploadFile=File(...)):
    try:
        data=await file.read(25*1024*1024+1)
        if not data or len(data)>25*1024*1024:
            raise HTTPException(400,"PCAP limit is 25 MB")
        async with gate:
            blob,count=await asyncio.to_thread(recover_http,data)
        return Response(blob,media_type="application/zip",headers={"Content-Disposition":'attachment; filename="http-objects.zip"',"X-Recovered-Count":str(count)})
    except HTTPException:raise
    except Exception as e:raise HTTPException(422,"HTTP object recovery failed") from e
    finally:await file.close()
