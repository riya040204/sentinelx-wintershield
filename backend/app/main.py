from app.api.automated_routes import router as automated_router
from fastapi import FastAPI

from app.api.routes import router as investigation_router
from app.api.graph_routes import router as graph_router

app = FastAPI(
    title="SENTINELX WinterShield",
    description="AI-assisted winter relief fraud investigation platform",
    version="1.0.0",
)

app.include_router(investigation_router)
app.include_router(graph_router)
app.include_router(automated_router)


@app.get("/")
def root():
    return {
        "project": "SENTINELX WinterShield",
        "status": "running",
        "message": "Investigation and Graph Intelligence APIs are ready",
    }


@app.get("/health")
def health():
    return {"status": "healthy"}