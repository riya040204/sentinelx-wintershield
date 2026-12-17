
from fastapi import FastAPI

from app.api.routes import router as investigation_router

app = FastAPI(
    title="SENTINELX WinterShield",
    description="AI-assisted winter relief fraud investigation platform",
    version="1.0.0",
)

app.include_router(investigation_router)


@app.get("/")
def root():
    return {
        "project": "SENTINELX WinterShield",
        "status": "running",
        "message": "Investigation API is ready",
    }


@app.get("/health")
def health():
    return {"status": "healthy"}
