import asyncio
from contextlib import asynccontextmanager, suppress

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.api.azure import router as azure_router
from backend.api.azure_monitor import router as azure_monitor_router
from backend.api.chat import router as chat_router
from backend.api.reports import router as reports_router
from backend.providers.ai_provider import prewarm_ollama_vision


@asynccontextmanager
async def lifespan(app: FastAPI):
    vision_warmup = asyncio.create_task(prewarm_ollama_vision())
    yield
    if not vision_warmup.done():
        vision_warmup.cancel()
        with suppress(asyncio.CancelledError):
            await vision_warmup

app = FastAPI(
    title="TechOps AI",
    description="Universal AI Assistant for IT and Cloud Operations",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(chat_router, prefix="/api")
app.include_router(reports_router, prefix="/api", tags=["Reports"])
app.include_router(azure_router, prefix="/api/azure", tags=["Azure Operations"])
app.include_router(
    azure_monitor_router,
    prefix="/api/azure/monitor",
    tags=["Azure Monitoring"]
)

@app.get("/")
async def root():
    return {
        "application": "TechOps AI",
        "status": "Running",
        "message": "Welcome to TechOps AI"
    }

@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "backend": "online"
    }
