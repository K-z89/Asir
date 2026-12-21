"""Protect a FastAPI service per client IP.   pip install fastapi uvicorn"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fastapi import FastAPI

from asir import Config, Asir
from asir.asgi import AsirASGI

app = FastAPI()
guard = Asir(Config(user_capacity=20, user_refill_per_sec=5, db_path="api_guard.db"))
app.add_middleware(AsirASGI, guard=guard)   # behind your own proxy: trust_proxy_headers=True


@app.get("/")
async def root():
    return {"ok": True}
