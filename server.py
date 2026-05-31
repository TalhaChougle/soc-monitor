"""
SOC Monitor - Backend Server
Run: pip install fastapi uvicorn --break-system-packages
Start: python server.py
"""

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from typing import Optional
import uvicorn, json, time, asyncio, uuid, platform, socket

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── In-memory store ───────────────────────────────────────────────────────────
agents = {}       # id -> agent dict
events = []       # list of event strings
ws_clients = []   # active websocket connections

# ── Models ────────────────────────────────────────────────────────────────────
class AgentCheckin(BaseModel):
    id: str
    hostname: str
    os: str
    ip: str
    internal_ip: str
    user: str
    arch: str
    cpu: str
    ram: str
    antivirus: str
    firewall: str
    privilege: str
    process: str
    country: str = "Unknown"
    lat: float = 0.0
    lng: float = 0.0

class CommandResult(BaseModel):
    agent_id: str
    command: str
    output: str

# ── Helpers ───────────────────────────────────────────────────────────────────
def log_event(msg: str, kind: str = "*"):
    ts = time.strftime("%H:%M:%S")
    entry = f"[{ts}] [{kind}] {msg}"
    events.append(entry)
    if len(events) > 200:
        events.pop(0)
    return entry

async def broadcast(data: dict):
    dead = []
    for ws in ws_clients:
        try:
            await ws.send_json(data)
        except:
            dead.append(ws)
    for ws in dead:
        ws_clients.remove(ws)

# ── Routes ────────────────────────────────────────────────────────────────────

@app.get("/")
def root():
    return {"status": "Blackout C2 Server Online", "agents": len(agents)}

@app.post("/checkin")
async def checkin(data: AgentCheckin):
    now = time.time()
    is_new = data.id not in agents

    agents[data.id] = {
        **data.dict(),
        "status": "ONLINE",
        "first_seen": agents.get(data.id, {}).get("first_seen", time.strftime("%m/%d/%Y %I:%M:%S %p")),
        "last_seen": time.strftime("%m/%d/%Y %I:%M:%S %p"),
        "last_ping": now,
        "uptime_start": agents.get(data.id, {}).get("uptime_start", now),
        "ping": "0ms",
    }

    if is_new:
        msg = log_event(f"New connection from {data.ip} — Agent {data.id[:10]} registered.", "+")
        log_event(f"System information gathered from {data.hostname}.")
    else:
        log_event(f"Agent {data.id[:10]} checked in from {data.ip}.")

    await broadcast({"type": "agent_update", "agents": list(agents.values()), "events": events[-20:]})
    return {"status": "ok", "id": data.id}

@app.get("/agents")
def get_agents():
    now = time.time()
    for a in agents.values():
        if now - a.get("last_ping", 0) > 30:
            a["status"] = "OFFLINE"
        else:
            a["status"] = "ONLINE"
    return list(agents.values())

@app.get("/events")
def get_events():
    return events

@app.post("/result")
async def post_result(data: CommandResult):
    log_event(f"[{data.agent_id[:8]}] CMD: {data.command}")
    log_event(f"[{data.agent_id[:8]}] OUTPUT: {data.output[:80]}")
    await broadcast({"type": "command_result", "agent_id": data.agent_id, "command": data.command, "output": data.output})
    return {"status": "ok"}

@app.get("/stats")
def get_stats():
    import psutil
    return {
        "cpu": psutil.cpu_percent(interval=0.1),
        "ram": psutil.virtual_memory().percent,
        "disk": psutil.disk_usage("/").percent,
        "net_sent": psutil.net_io_counters().bytes_sent,
        "net_recv": psutil.net_io_counters().bytes_recv,
    }

@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    await ws.accept()
    ws_clients.append(ws)
    log_event("Dashboard connected via WebSocket.")
    try:
        await ws.send_json({
            "type": "init",
            "agents": list(agents.values()),
            "events": events[-50:]
        })
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        ws_clients.remove(ws)
        log_event("Dashboard disconnected.")

# ── Background task: mark offline agents ─────────────────────────────────────
@app.on_event("startup")
async def startup():
    asyncio.create_task(heartbeat_checker())

async def heartbeat_checker():
    while True:
        await asyncio.sleep(10)
        now = time.time()
        changed = False
        for a in agents.values():
            old = a["status"]
            a["status"] = "ONLINE" if now - a.get("last_ping", 0) < 30 else "OFFLINE"
            if a["status"] != old:
                log_event(f"Agent {a['id'][:10]} went {a['status']}.", "!" if a["status"]=="OFFLINE" else "+")
                changed = True
        if changed:
            await broadcast({"type": "agent_update", "agents": list(agents.values()), "events": events[-20:]})

if __name__ == "__main__":
    import os
    port = int(os.environ.get("PORT", 4444))
    print("\n[+] Blackout C2 Server starting...")
    print(f"[+] Host: http://0.0.0.0:{port}")
    print(f"[+] Dashboard WebSocket: ws://0.0.0.0:{port}/ws")
    print(f"[+] Waiting for agents...\n")
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="warning")
