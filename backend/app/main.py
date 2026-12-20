import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.automated_routes import router as automated_router
from app.api.graph_routes import router as graph_router
from app.api.platform_routes import router as platform_router
from app.api.routes import router as investigation_router
from app.db import Database
from app.relief import router as relief_router

DB_PATH = os.getenv("SENTINELX_DB_PATH")
db = Database(DB_PATH)
db.init()

app = FastAPI(
    title="SENTINELX WinterShield",
    description="AI-assisted winter relief fraud investigation platform",
    version="1.1.0",
)

# Local demo CORS (frontend dev server). Tighten for production.
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(investigation_router)
app.include_router(graph_router)
app.include_router(automated_router)
app.include_router(platform_router)
app.include_router(relief_router)


@app.get("/")
def root():
    return {
        "project": "SENTINELX WinterShield",
        "status": "running",
        "message": "Investigation, graph, ingestion, and response workflow APIs are ready",
    }


@app.get("/health")
def health():
    return {"status": "healthy"}
