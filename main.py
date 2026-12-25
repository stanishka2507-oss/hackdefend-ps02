import os
import shutil
import tempfile
from typing import List, Optional
from fastapi import FastAPI, File, UploadFile
from fastapi.middleware.cors import CORSMiddleware

from timeline import generate_timeline
from apk_analyzer import analyze_apk

app = FastAPI(title="HackDefend PS02 - Mobile Forensics API")

# Taaki frontend dashboard is API se connect kar sake
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
def home():
    return {"status": "ok", "message": "Mobile Evidence Timeline & APK Security API is running!"}

@app.post("/api/timeline")
async def create_timeline(
    calls: Optional[UploadFile] = File(None),
    sms: Optional[UploadFile] = File(None),
    locations: Optional[UploadFile] = File(None),
):
    temp_dir = tempfile.mkdtemp()
    try:
        calls_path = sms_path = locations_path = None

        if calls:
            calls_path = os.path.join(temp_dir, "calls.csv")
            with open(calls_path, "wb") as f:
                shutil.copyfileobj(calls.file, f)

        if sms:
            sms_path = os.path.join(temp_dir, "sms.csv")
            with open(sms_path, "wb") as f:
                shutil.copyfileobj(sms.file, f)

        if locations:
            locations_path = os.path.join(temp_dir, "locations.csv")
            with open(locations_path, "wb") as f:
                shutil.copyfileobj(locations.file, f)

        events = generate_timeline(
            calls_path=calls_path,
            sms_path=sms_path,
            locations_path=locations_path,
        )
        return {"total_events": len(events), "timeline": events}
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)

@app.post("/api/analyze-apk")
async def scan_apk(file: UploadFile = File(...)):
    temp_dir = tempfile.mkdtemp()
    try:
        apk_path = os.path.join(temp_dir, file.filename)
        with open(apk_path, "wb") as f:
            shutil.copyfileobj(file.file, f)

        report = analyze_apk(apk_path)
        return report
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)