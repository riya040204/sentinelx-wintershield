from fastapi import FastAPI
from app.api.graph_routes import router as graph_router

app = FastAPI(title="SENTINELX WinterShield — Agent 3 Graph Intelligence", version="1.0.0")
app.include_router(graph_router)

@app.get("/health")
def health():
    return {"status": "ok", "agent": "Graph Intelligence Analyst"}
