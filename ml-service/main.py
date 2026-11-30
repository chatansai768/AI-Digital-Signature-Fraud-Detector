from fastapi import FastAPI
from pydantic import BaseModel, ConfigDict, Field

from model_engine import analyze_features

app = FastAPI(title="AI-Digital-Signature-Fraud-Detector ML Service")


class FeatureRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    events_last_1h: float = Field(ge=0)
    signs_last_1h: float = Field(ge=0)
    tamper_count_24h: float = Field(ge=0)
    failure_ratio_24h: float = Field(ge=0, le=1)
    off_hours_ratio: float = Field(ge=0, le=1)
    unique_ips_24h: float = Field(ge=0)
    unique_user_agents_24h: float = Field(ge=0)
    min_inter_event_seconds: float = Field(ge=0)


@app.get("/health")
def health():
    return {"status": "ok", "model": "IsolationForest"}


@app.post("/analyze")
def analyze(request: FeatureRequest):
    return analyze_features(request.model_dump())
