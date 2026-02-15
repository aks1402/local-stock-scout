from fastapi import FastAPI

app = FastAPI(title="Local Stock Scout")

@app.get("/health")
def health():
    return {"ok": True}
