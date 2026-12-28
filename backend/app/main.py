"""
Aegis AI Companion ML Microservice (FastAPI).
Attach to the Node/React web platform via ML_SERVICE_URL when running PyTorch,
scikit-learn, XGBoost, OpenCV, librosa, or Scapy models locally or via Docker.
"""
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

app = FastAPI(title="Aegis AI ML Service", version="1.0.0")


class PhishingRequest(BaseModel):
    url: str = Field(default="", max_length=2000)
    email_text: str = Field(default="", max_length=15000)


@app.get("/health")
def health():
    return {
        "status": "ok",
        "service": "aegis-ml-fastapi",
        "note": "Train and place serialized artifacts under ai_models/<module>/ before enabling inference.",
    }


@app.post("/api/v1/phishing/predict")
def predict_phishing(req: PhishingRequest):
    if not req.url.strip() and not req.email_text.strip():
        raise HTTPException(status_code=400, detail="Provide a URL or email_text.")
    return {
        "status": "awaiting_trained_model",
        "instructions": "Run python ai_models/phishing/train.py on verified PhishTank/OpenPhish/Tranco CSV splits.",
    }
