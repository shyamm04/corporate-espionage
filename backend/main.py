from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from database import engine, Base
from modules.dlp.router import router as dlp_router
from modules.email_threat.api import router as email_router
from modules.email_threat.router import router as shared_email_router
# Member 3 adds: from modules.network_ids.router import router as network_router
# Member 4 adds: from modules.ueba.router import router as ueba_router

Base.metadata.create_all(bind=engine)

app = FastAPI(title="SentinelX API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(dlp_router)
app.include_router(email_router)
app.include_router(shared_email_router)
# app.include_router(network_router)
# app.include_router(ueba_router)

@app.get("/health")
def health():
    return {"status": "ok", "service": "SentinelX"}
