import os
import uuid
import hashlib
from datetime import datetime
from typing import Optional

import requests
import psycopg2
from psycopg2.extras import RealDictCursor
from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Header, Depends
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

app = FastAPI(title="YouTok")

DATABASE_URL = os.getenv("DATABASE_URL")
IMAGEKIT_URL_ENDPOINT = os.getenv("IMAGEKIT_URL_ENDPOINT", "")
IMAGEKIT_PUBLIC_KEY = os.getenv("IMAGEKIT_PUBLIC_KEY", "")
IMAGEKIT_PRIVATE_KEY = os.getenv("IMAGEKIT_PRIVATE_KEY", "")


def get_db():
    if not DATABASE_URL:
        raise RuntimeError("Не задана переменная окружения DATABASE_URL")
    dsn = DATABASE_URL
    if "sslmode=" not in dsn:
        sep = "&" if "?" in dsn else "?"
        dsn = f"{dsn}{sep}sslmode=require"
    return psycopg2.connect(dsn, cursor_factory=RealDictCursor)


def init_db():
    if not DATABASE_URL:
        return
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id SERIAL PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                nickname TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                api_key TEXT UNIQUE NOT NULL,
                token TEXT,
                created_at TEXT NOT NULL
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS videos (
                id SERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id),
                video_url TEXT NOT NULL,
                description TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        cur.execute("""
            ALTER TABLE videos ADD COLUMN IF NOT EXISTS video_url TEXT
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS likes (
                user_id INTEGER NOT NULL,
                video_id INTEGER NOT NULL,
                PRIMARY KEY (user_id, video_id)
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS follows (
                follower_id INTEGER NOT NULL,
                following_id INTEGER NOT NULL,
                PRIMARY KEY (follower_id, following_id)
            )
        """)
        conn.commit()
    finally:
        conn.close()


init_db()


def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def get_current_user(authorization: Optional[str] = Header(None)):
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.replace("Bearer ", "").strip()
    if not token:
        return None
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute("SELECT * FROM users WHERE token = %s", (token,))
        user = cur.fetchone()
        return dict(user) if user else None
    finally:
        conn.close()


class AuthRequest(BaseModel):
    username: str
    nickname: Optional[str] = None
    password: str


class UpdateProfileRequest(BaseModel):
    username: str
    nickname: str


@app.post("/api/register")
def register(data: AuthRequest):
    username = data.username.strip().lower()
    nickname = (data.nickname or data.username).strip()
    if len(username) < 3 or not username.isalnum():
        raise HTTPException(status_code=400, detail="Юзернейм должен быть от 3 символов (только латиница и цифры)")
    if len(data.password) < 4:
        raise HTTPException(status_code=400, detail="Пароль должен быть от 4 символов")

    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute("SELECT id FROM users WHERE username = %s", (username,))
        if cur.fetchone():
            raise HTTPException(status_code=400, detail="Этот юзернейм уже занят")

        token = uuid.uuid4().hex
        api_key = "ytk_" + uuid.uuid4().hex
        now = datetime.utcnow().isoformat()
        cur.execute(
            """
            INSERT INTO users (username, nickname, password_hash, api_key, token, created_at)
            VALUES (%s, %s, %s, %s, %s, %s)
            RETURNING id, username, nickname, api_key, token
            """,
            (username, nickname, hash_password(data.password), api_key, token, now)
        )
        user = cur.fetchone()
        conn.commit()
        return dict(user)
    finally:
        conn.close()


@app.post("/api/login")
def login(data: AuthRequest):
    username = data.username.strip().lower()
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT * FROM users WHERE username = %s AND password_hash = %s",
            (username, hash_password(data.password))
        )
        user = cur.fetchone()
        if not user:
            raise HTTPException(status_code=401, detail="Неверный юзернейм или пароль")

        token = uuid.uuid4().hex
        cur.execute("UPDATE users SET token = %s WHERE id = %s", (token, user["id"]))
        conn.commit()
        cur.execute(
            "SELECT id, username, nickname, api_key, token FROM users WHERE id = %s",
            (user["id"],)
        )
        updated = cur.fetchone()
        return dict(updated)
    finally:
        conn.close()


@app.get("/api/me")
def get_me(user=Depends(get_current_user)):
    if not user:
        raise HTTPException(status_code=401, detail="Не авторизован")
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) AS c FROM follows WHERE following_id = %s", (user["id"],))
        followers_count = cur.fetchone()["c"]
        cur.execute("SELECT COUNT(*) AS c FROM follows WHERE follower_id = %s", (user["id"],))
        following_count = cur.fetchone()["c"]
        cur.execute("""
            SELECT COUNT(*) AS c FROM likes
            JOIN videos ON likes.video_id = videos.id
            WHERE videos.user_id = %s
        """, (user["id"],))
        likes_received = cur.fetchone()["c"]
        cur.execute(
            "SELECT id, video_url, description, created_at FROM videos WHERE user_id = %s ORDER BY id DESC",
            (user["id"],)
        )
        videos = cur.fetchall()
        return {
            "id": user["id"],
            "username": user["username"],
            "nickname": user["nickname"],
            "api_key": user["api_key"],
            "followers": followers_count,
            "following": following_count,
            "likes": likes_received,
            "videos": [dict(v) for v in videos]
        }
    finally:
        conn.close()


@app.post("/api/profile/update")
def update_profile(data: UpdateProfileRequest, user=Depends(get_current_user)):
    if not user:
        raise HTTPException(status_code=401, detail="Не авторизован")
    new_username = data.username.strip().lower()
    new_nickname = data.nickname.strip()
    if len(new_username) < 3 or not new_username.isalnum():
        raise HTTPException(status_code=400, detail="Юзернейм от 3 символов (латиница и цифры)")
    if len(new_nickname) < 1:
        raise HTTPException(status_code=400, detail="Введите никнейм")

    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT id FROM users WHERE username = %s AND id != %s",
            (new_username, user["id"])
        )
        if cur.fetchone():
            raise HTTPException(status_code=400, detail="Этот юзернейм уже занят")

        cur.execute(
            "UPDATE users SET username = %s, nickname = %s WHERE id = %s",
            (new_username, new_nickname, user["id"])
        )
        conn.commit()
        return {"status": "ok", "username": new_username, "nickname": new_nickname}
    finally:
        conn.close()


@app.get("/api/users/{target_id}")
def get_user_profile(target_id: int, current_user=Depends(get_current_user)):
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute("SELECT id, username, nickname FROM users WHERE id = %s", (target_id,))
        target = cur.fetchone()
        if not target:
            raise HTTPException(status_code=404, detail="Пользователь не найден")

        cur.execute("SELECT COUNT(*) AS c FROM follows WHERE following_id = %s", (target_id,))
        followers_count = cur.fetchone()["c"]
        cur.execute("SELECT COUNT(*) AS c FROM follows WHERE follower_id = %s", (target_id,))
        following_count = cur.fetchone()["c"]
        cur.execute("""
            SELECT COUNT(*) AS c FROM likes
            JOIN videos ON likes.video_id = videos.id
            WHERE videos.user_id = %s
        """, (target_id,))
        likes_received = cur.fetchone()["c"]
        cur.execute(
            "SELECT id, video_url, description, created_at FROM videos WHERE user_id = %s ORDER BY id DESC",
            (target_id,)
        )
        videos = cur.fetchall()

        is_following = False
        if current_user:
            cur.execute(
                "SELECT 1 FROM follows WHERE follower_id = %s AND following_id = %s",
                (current_user["id"], target_id)
            )
            is_following = bool(cur.fetchone())

        return {
            "id": target["id"],
            "username": target["username"],
            "nickname": target["nickname"],
            "followers": followers_count,
            "following": following_count,
            "likes": likes_received,
            "is_following": is_following,
            "videos": [dict(v) for v in videos]
        }
    finally:
        conn.close()


@app.post("/api/videos/upload")
async def upload_video(
    description: str = Form(""),
    file: UploadFile = File(...),
    user=Depends(get_current_user)
):
    if not user:
        raise HTTPException(status_code=401, detail="Войдите в аккаунт для загрузки видео")
    if not file.content_type or not file.content_type.startswith("video/"):
        raise HTTPException(status_code=400, detail="Разрешены только видеофайлы")
    if not IMAGEKIT_PRIVATE_KEY:
        raise HTTPException(status_code=500, detail="Не настроен IMAGEKIT_PRIVATE_KEY")

    ext = os.path.splitext(file.filename or "video.mp4")[1] or ".mp4"
    safe_name = f"{uuid.uuid4().hex}{ext}"

    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Пустой видеофайл")

    try:
        resp = requests.post(
            "https://upload.upload.imagekit.io/api/v1/files/upload",
            auth=(IMAGEKIT_PRIVATE_KEY, ""),
            files={"file": (safe_name, content, file.content_type)},
            data={
                "fileName": safe_name,
                "folder": "/youtok_videos",
            },
            timeout=120,
        )
    except requests.RequestException as exc:
        raise HTTPException(status_code=502, detail=f"Ошибка загрузки в ImageKit: {exc}")

    if resp.status_code not in (200, 201):
        raise HTTPException(status_code=502, detail=f"ImageKit вернул ошибку: {resp.text}")

    payload = resp.json()
    video_url = payload.get("url")
    if not video_url:
        raise HTTPException(status_code=502, detail="ImageKit не вернул URL видео")

    conn = get_db()
    try:
        cur = conn.cursor()
        now = datetime.utcnow().isoformat()
        cur.execute(
            "INSERT INTO videos (user_id, video_url, description, created_at) VALUES (%s, %s, %s, %s)",
            (user["id"], video_url, description.strip(), now)
        )
        conn.commit()
        return {"status": "ok", "url": video_url}
    finally:
        conn.close()


@app.get("/api/feed")
def get_feed(user=Depends(get_current_user)):
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute("""
            SELECT videos.id, videos.video_url, videos.description, videos.created_at,
                   users.id AS author_id, users.username AS author_username, users.nickname AS author_nickname
            FROM videos
            JOIN users ON videos.user_id = users.id
            ORDER BY videos.id DESC
        """)
        rows = cur.fetchall()

        result = []
        for r in rows:
            vid = r["id"]
            cur.execute("SELECT COUNT(*) AS c FROM likes WHERE video_id = %s", (vid,))
            likes_count = cur.fetchone()["c"]
            liked = False
            is_following = False
            if user:
                cur.execute(
                    "SELECT 1 FROM likes WHERE user_id = %s AND video_id = %s",
                    (user["id"], vid)
                )
                liked = bool(cur.fetchone())
                cur.execute(
                    "SELECT 1 FROM follows WHERE follower_id = %s AND following_id = %s",
                    (user["id"], r["author_id"])
                )
                is_following = bool(cur.fetchone())
            result.append({
                "id": vid,
                "url": r["video_url"],
                "description": r["description"],
                "author_id": r["author_id"],
                "author_username": r["author_username"],
                "author_nickname": r["author_nickname"],
                "likes_count": likes_count,
                "liked": liked,
                "is_following": is_following
            })
        return result
    finally:
        conn.close()


@app.post("/api/videos/{video_id}/like")
def toggle_like(video_id: int, user=Depends(get_current_user)):
    if not user:
        raise HTTPException(status_code=401, detail="Нужна авторизация")
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT 1 FROM likes WHERE user_id = %s AND video_id = %s",
            (user["id"], video_id)
        )
        existing = cur.fetchone()
        if existing:
            cur.execute(
                "DELETE FROM likes WHERE user_id = %s AND video_id = %s",
                (user["id"], video_id)
            )
            liked = False
        else:
            cur.execute(
                "INSERT INTO likes (user_id, video_id) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                (user["id"], video_id)
            )
            liked = True
        conn.commit()
        cur.execute("SELECT COUNT(*) AS c FROM likes WHERE video_id = %s", (video_id,))
        count = cur.fetchone()["c"]
        return {"liked": liked, "likes_count": count}
    finally:
        conn.close()


@app.post("/api/users/{target_id}/follow")
def toggle_follow(target_id: int, user=Depends(get_current_user)):
    if not user:
        raise HTTPException(status_code=401, detail="Нужна авторизация")
    if user["id"] == target_id:
        raise HTTPException(status_code=400, detail="Нельзя подписаться на себя")
    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT 1 FROM follows WHERE follower_id = %s AND following_id = %s",
            (user["id"], target_id)
        )
        existing = cur.fetchone()
        if existing:
            cur.execute(
                "DELETE FROM follows WHERE follower_id = %s AND following_id = %s",
                (user["id"], target_id)
            )
            following = False
        else:
            cur.execute(
                "INSERT INTO follows (follower_id, following_id) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                (user["id"], target_id)
            )
            following = True
        conn.commit()
        return {"following": following}
    finally:
        conn.close()


HTML_PAGE = """<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
<title>YouTok</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
  body { background: #000; color: #fff; overflow: hidden; height: 100vh; display: flex; justify-content: center; }
  .app-shell { width: 100%; max-width: 460px; height: 100vh; background: #0b0b0e; position: relative; display: flex; flex-direction: column; border-left: 1px solid #1f1f26; border-right: 1px solid #1f1f26; }

  /* Top Bar */
  .top-bar { position: absolute; top: 0; left: 0; right: 0; height: 56px; z-index: 20; display: flex; align-items: center; justify-content: space-between; padding: 0 16px; background: linear-gradient(to bottom, rgba(0,0,0,0.75), transparent); pointer-events: none; }
  .brand { font-size: 20px; font-weight: 800; letter-spacing: 0.5px; pointer-events: auto; display: flex; align-items: center; gap: 8px; }
  .brand-dot { width: 10px; height: 10px; border-radius: 50%; background: #ff2a55; display: inline-block; }
  .icon-btn { pointer-events: auto; background: rgba(255,255,255,0.12); border: none; color: #fff; width: 38px; height: 38px; border-radius: 50%; display: flex; align-items: center; justify-content: center; cursor: pointer; backdrop-filter: blur(6px); }
  .icon-btn:active { transform: scale(0.94); }

  /* Views */
  .view { flex: 1; height: calc(100vh - 60px); overflow-y: auto; display: none; }
  .view.active { display: block; }

  /* Feed */
  .feed-container { height: calc(100vh - 60px); overflow-y: scroll; scroll-snap-type: y mandatory; scrollbar-width: none; }
  .feed-container::-webkit-scrollbar { display: none; }
  .video-card { width: 100%; height: calc(100vh - 60px); scroll-snap-align: start; position: relative; background: #000; display: flex; align-items: center; justify-content: center; }
  .video-card video { width: 100%; height: 100%; object-fit: cover; }

  .video-overlay { position: absolute; bottom: 0; left: 0; right: 0; padding: 20px 72px 20px 16px; background: linear-gradient(to top, rgba(0,0,0,0.85), transparent); pointer-events: none; }
  .author-row { display: flex; align-items: center; gap: 8px; margin-bottom: 6px; pointer-events: auto; }
  .author-name { font-weight: 700; font-size: 16px; cursor: pointer; }
  .author-id-badge { font-size: 12px; background: rgba(255,255,255,0.15); padding: 2px 7px; border-radius: 10px; color: #ddd; }
  .video-desc { font-size: 14px; color: #eaeaea; line-height: 1.35; word-break: break-word; }

  .side-actions { position: absolute; right: 12px; bottom: 24px; display: flex; flex-direction: column; align-items: center; gap: 18px; z-index: 10; }
  .action-item { display: flex; flex-direction: column; align-items: center; gap: 4px; cursor: pointer; }
  .action-circle { width: 46px; height: 46px; border-radius: 50%; background: rgba(25,25,32,0.75); display: flex; align-items: center; justify-content: center; backdrop-filter: blur(4px); border: 1px solid rgba(255,255,255,0.08); }
  .action-count { font-size: 12px; font-weight: 600; color: #fff; text-shadow: 0 1px 3px rgba(0,0,0,0.8); }
  .follow-pill { font-size: 12px; font-weight: 600; padding: 4px 10px; border-radius: 12px; border: 1px solid #ff2a55; background: #ff2a55; color: #fff; cursor: pointer; }
  .follow-pill.following { background: transparent; border-color: rgba(255,255,255,0.4); color: #ddd; }

  /* Bottom Nav */
  .bottom-nav { height: 60px; background: #0b0b0e; border-top: 1px solid #1f1f26; display: flex; align-items: center; justify-content: space-around; z-index: 20; }
  .nav-btn { background: none; border: none; color: #888; display: flex; flex-direction: column; align-items: center; gap: 4px; font-size: 11px; cursor: pointer; width: 80px; }
  .nav-btn.active { color: #fff; }
  .upload-btn-box { width: 44px; height: 30px; background: #ff2a55; border-radius: 8px; display: flex; align-items: center; justify-content: center; color: #fff; }

  /* Panels (Profile, Upload, Settings, Auth) */
  .panel { padding: 72px 20px 30px 20px; }
  .panel-title { font-size: 22px; font-weight: 700; margin-bottom: 18px; }
  .card-box { background: #15151c; border: 1px solid #24242e; border-radius: 14px; padding: 16px; margin-bottom: 16px; }
  .input-group { margin-bottom: 14px; }
  .input-group label { display: block; font-size: 13px; color: #aaa; margin-bottom: 6px; }
  .input-field { width: 100%; background: #1c1c24; border: 1px solid #2e2e3a; color: #fff; padding: 12px; border-radius: 10px; font-size: 14px; outline: none; }
  .input-field:focus { border-color: #ff2a55; }
  .input-field[readonly] { color: #8f8fa3; background: #131318; cursor: not-allowed; }
  .primary-btn { width: 100%; background: #ff2a55; color: #fff; border: none; padding: 13px; border-radius: 10px; font-size: 15px; font-weight: 600; cursor: pointer; }
  .secondary-btn { width: 100%; background: #23232e; color: #fff; border: none; padding: 12px; border-radius: 10px; font-size: 14px; font-weight: 600; cursor: pointer; margin-top: 8px; }

  .profile-header { display: flex; flex-direction: column; align-items: center; text-align: center; margin-bottom: 20px; }
  .avatar-circle { width: 76px; height: 76px; border-radius: 50%; background: linear-gradient(135deg, #ff2a55, #6c2bd9); display: flex; align-items: center; justify-content: center; font-size: 28px; font-weight: 800; margin-bottom: 10px; }
  .stats-row { display: flex; justify-content: center; gap: 28px; margin: 16px 0; }
  .stat-box { display: flex; flex-direction: column; align-items: center; }
  .stat-num { font-size: 18px; font-weight: 700; }
  .stat-label { font-size: 12px; color: #888; }

  .video-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 4px; margin-top: 12px; }
  .grid-item { aspect-ratio: 9/16; background: #181820; border-radius: 6px; overflow: hidden; position: relative; }
  .grid-item video { width: 100%; height: 100%; object-fit: cover; }

  .modal-backdrop { position: absolute; inset: 0; background: rgba(0,0,0,0.82); z-index: 50; display: none; align-items: center; justify-content: center; padding: 20px; }
  .modal-backdrop.open { display: flex; }
  .modal-card { width: 100%; background: #15151c; border: 1px solid #282834; border-radius: 16px; padding: 20px; }
  .modal-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px; }
  .empty-state { text-align: center; color: #777; padding: 60px 20px; font-size: 15px; }
  .error-text { color: #ff5c7c; font-size: 13px; margin-bottom: 10px; }
</style>
</head>
<body>

<div class="app-shell">
  <!-- Top Bar -->
  <div class="top-bar">
    <div class="brand">
      <span class="brand-dot"></span>
      <span>YouTok</span>
    </div>
    <button class="icon-btn" id="settingsBtn" title="Настройки">
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <circle cx="12" cy="12" r="3"></circle>
        <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"></path>
      </svg>
    </button>
  </div>

  <!-- Feed View -->
  <div id="viewFeed" class="view active">
    <div id="feedContainer" class="feed-container"></div>
  </div>

  <!-- Upload View -->
  <div id="viewUpload" class="view panel">
    <div class="panel-title">Загрузить видео</div>
    <div class="card-box">
      <div id="uploadError" class="error-text"></div>
      <div class="input-group">
        <label>Выберите видеофайл (MP4, WebM)</label>
        <input type="file" id="videoFileInput" accept="video/*" class="input-field">
      </div>
      <div class="input-group">
        <label>Описание</label>
        <input type="text" id="videoDescInput" placeholder="О чем это видео..." class="input-field">
      </div>
      <button class="primary-btn" id="uploadSubmitBtn">Опубликовать</button>
    </div>
  </div>

  <!-- Profile View -->
  <div id="viewProfile" class="view panel">
    <div id="profileContent"></div>
  </div>

  <!-- Bottom Navigation -->
  <div class="bottom-nav">
    <button class="nav-btn active" data-target="viewFeed">
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <path d="M3 9l9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"></path>
        <polyline points="9 22 9 12 15 12 15 22"></polyline>
      </svg>
      <span>Лента</span>
    </button>
    <button class="nav-btn" data-target="viewUpload">
      <div class="upload-btn-box">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
          <line x1="12" y1="5" x2="12" y2="19"></line>
          <line x1="5" y1="12" x2="19" y2="12"></line>
        </svg>
      </div>
    </button>
    <button class="nav-btn" data-target="viewProfile">
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"></path>
        <circle cx="12" cy="7" r="4"></circle>
      </svg>
      <span>Профиль</span>
    </button>
  </div>

  <!-- Settings Modal -->
  <div class="modal-backdrop" id="settingsModal">
    <div class="modal-card">
      <div class="modal-header">
        <h3 style="font-size: 18px;">Настройки</h3>
        <button class="icon-btn" id="closeSettingsBtn" style="width:32px;height:32px;">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <line x1="18" y1="6" x2="6" y2="18"></line>
            <line x1="6" y1="6" x2="18" y2="18"></line>
          </svg>
        </button>
      </div>
      <div id="settingsBody"></div>
    </div>
  </div>
</div>

<script>
  let token = localStorage.getItem("yt_token") || "";
  let currentUser = null;

  const heartSvg = (filled) => `
    <svg width="24" height="24" viewBox="0 0 24 24" fill="${filled ? '#ff2a55' : 'none'}" stroke="${filled ? '#ff2a55' : '#ffffff'}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
      <path d="M20.84 4.61a5.5 5.5 0 0 0-7.78 0L12 5.67l-1.06-1.06a5.5 5.5 0 0 0-7.78 7.78l1.06 1.06L12 21.23l7.78-7.78 1.06-1.06a5.5 5.5 0 0 0 0-7.78z"></path>
    </svg>
  `;

  const userSvg = () => `
    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#ffffff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
      <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"></path>
      <circle cx="12" cy="7" r="4"></circle>
    </svg>
  `;

  async function api(url, options = {}) {
    options.headers = options.headers || {};
    if (token) {
      options.headers["Authorization"] = "Bearer " + token;
    }
    const res = await fetch(url, options);
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.detail || "Ошибка запроса");
    }
    return data;
  }

  async function init() {
    if (token) {
      try {
        currentUser = await api("/api/me");
      } catch (e) {
        token = "";
        localStorage.removeItem("yt_token");
        currentUser = null;
      }
    }
    loadFeed();
  }

  // Navigation
  document.querySelectorAll(".nav-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".nav-btn").forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      const target = btn.getAttribute("data-target");
      document.querySelectorAll(".view").forEach(v => v.classList.remove("active"));
      document.getElementById(target).classList.add("active");

      if (target === "viewFeed") loadFeed();
      if (target === "viewProfile") renderMyProfile();
    });
  });

  // Feed
  async function loadFeed() {
    const container = document.getElementById("feedContainer");
    try {
      const videos = await api("/api/feed");
      if (!videos.length) {
        container.innerHTML = `<div class="empty-state">Пока нет видео. Нажмите плюс внизу, чтобы загрузить первое.</div>`;
        return;
      }
      container.innerHTML = videos.map(v => `
        <div class="video-card">
          <video src="${v.url}" loop playsinline onclick="this.paused ? this.play() : this.pause()"></video>
          <div class="video-overlay">
            <div class="author-row">
              <span class="author-name" onclick="openUserProfile(${v.author_id})">${escapeHtml(v.author_nickname)}</span>
              <span class="author-id-badge">#${v.author_id}</span>
              ${currentUser && currentUser.id !== v.author_id ? `
                <button class="follow-pill ${v.is_following ? 'following' : ''}" onclick="toggleFollow(${v.author_id}, this)">
                  ${v.is_following ? 'Вы подписаны' : 'Подписаться'}
                </button>
              ` : ''}
            </div>
            <div class="video-desc">${escapeHtml(v.description)}</div>
          </div>
          <div class="side-actions">
            <div class="action-item" onclick="openUserProfile(${v.author_id})">
              <div class="action-circle">${userSvg()}</div>
              <span class="action-count">@${escapeHtml(v.author_username)}</span>
            </div>
            <div class="action-item" onclick="toggleLike(${v.id}, this)">
              <div class="action-circle">${heartSvg(v.liked)}</div>
              <span class="action-count">${v.likes_count}</span>
            </div>
          </div>
        </div>
      `).join("");

      setupAutoPlay();
    } catch (e) {
      container.innerHTML = `<div class="empty-state">Ошибка загрузки ленты</div>`;
    }
  }

  function setupAutoPlay() {
    const videos = document.querySelectorAll(".video-card video");
    const observer = new IntersectionObserver((entries) => {
      entries.forEach(entry => {
        if (entry.isIntersecting) {
          entry.target.play().catch(() => {});
        } else {
          entry.target.pause();
        }
      });
    }, { threshold: 0.7 });
    videos.forEach(v => observer.observe(v));
  }

  async function toggleLike(videoId, el) {
    if (!currentUser) {
      switchToProfileTab();
      return;
    }
    try {
      const res = await api(`/api/videos/${videoId}/like`, { method: "POST" });
      el.querySelector(".action-circle").innerHTML = heartSvg(res.liked);
      el.querySelector(".action-count").textContent = res.likes_count;
    } catch (e) {
      alert(e.message);
    }
  }

  async function toggleFollow(authorId, btn) {
    if (!currentUser) {
      switchToProfileTab();
      return;
    }
    try {
      const res = await api(`/api/users/${authorId}/follow`, { method: "POST" });
      btn.textContent = res.following ? "Вы подписаны" : "Подписаться";
      btn.classList.toggle("following", res.following);
    } catch (e) {
      alert(e.message);
    }
  }

  function switchToProfileTab() {
    document.querySelector('[data-target="viewProfile"]').click();
  }

  // Upload
  document.getElementById("uploadSubmitBtn").addEventListener("click", async () => {
    const errEl = document.getElementById("uploadError");
    errEl.textContent = "";
    if (!currentUser) {
      errEl.textContent = "Сначала войдите в аккаунт во вкладке Профиль.";
      return;
    }
    const fileInput = document.getElementById("videoFileInput");
    const descInput = document.getElementById("videoDescInput");
    if (!fileInput.files.length) {
      errEl.textContent = "Выберите видеофайл.";
      return;
    }
    const formData = new FormData();
    formData.append("file", fileInput.files[0]);
    formData.append("description", descInput.value);

    const btn = document.getElementById("uploadSubmitBtn");
    btn.disabled = true;
    btn.textContent = "Загрузка...";
    try {
      await api("/api/videos/upload", { method: "POST", body: formData });
      fileInput.value = "";
      descInput.value = "";
      document.querySelector('[data-target="viewFeed"]').click();
    } catch (e) {
      errEl.textContent = e.message;
    } finally {
      btn.disabled = false;
      btn.textContent = "Опубликовать";
    }
  });

  // Profile & Auth
  async function renderMyProfile() {
    const container = document.getElementById("profileContent");
    if (!currentUser) {
      container.innerHTML = `
        <div class="panel-title">Вход или регистрация</div>
        <div class="card-box">
          <div id="authError" class="error-text"></div>
          <div class="input-group">
            <label>Юзернейм (только латиница и цифры)</label>
            <input type="text" id="authUsername" class="input-field" placeholder="user123">
          </div>
          <div class="input-group">
            <label>Никнейм (для регистрации)</label>
            <input type="text" id="authNickname" class="input-field" placeholder="Ваше имя">
          </div>
          <div class="input-group">
            <label>Пароль</label>
            <input type="password" id="authPassword" class="input-field" placeholder="Пароль">
          </div>
          <button class="primary-btn" onclick="submitAuth('/api/login')">Войти</button>
          <button class="secondary-btn" onclick="submitAuth('/api/register')">Создать аккаунт</button>
        </div>
      `;
      return;
    }

    try {
      currentUser = await api("/api/me");
      container.innerHTML = `
        <div class="profile-header">
          <div class="avatar-circle">${escapeHtml(currentUser.nickname[0].toUpperCase())}</div>
          <div style="font-size:20px;font-weight:700;">${escapeHtml(currentUser.nickname)}</div>
          <div style="font-size:14px;color:#888;margin-top:2px;">@${escapeHtml(currentUser.username)} · ID #${currentUser.id}</div>
          <div class="stats-row">
            <div class="stat-box"><span class="stat-num">${currentUser.following}</span><span class="stat-label">Подписки</span></div>
            <div class="stat-box"><span class="stat-num">${currentUser.followers}</span><span class="stat-label">Подписчики</span></div>
            <div class="stat-box"><span class="stat-num">${currentUser.likes}</span><span class="stat-label">Лайки</span></div>
          </div>
        </div>

        <div class="card-box">
          <div style="font-size:15px;font-weight:600;margin-bottom:12px;">Редактировать профиль</div>
          <div id="editProfileMsg" class="error-text"></div>
          <div class="input-group">
            <label>Никнейм</label>
            <input type="text" id="editNickname" class="input-field" value="${escapeHtml(currentUser.nickname)}">
          </div>
          <div class="input-group">
            <label>Юзернейм</label>
            <input type="text" id="editUsername" class="input-field" value="${escapeHtml(currentUser.username)}">
          </div>
          <button class="primary-btn" onclick="saveProfileChanges()">Сохранить</button>
          <button class="secondary-btn" onclick="logout()">Выйти из аккаунта</button>
        </div>

        <div style="font-size:15px;font-weight:600;margin-top:16px;">Мои видео (${currentUser.videos.length})</div>
        <div class="video-grid">
          ${currentUser.videos.map(v => `
            <div class="grid-item">
              <video src="${v.video_url}" muted></video>
            </div>
          `).join("")}
        </div>
      `;
    } catch (e) {
      logout();
    }
  }

  async function openUserProfile(targetId) {
    document.querySelectorAll(".nav-btn").forEach(b => b.classList.remove("active"));
    document.querySelectorAll(".view").forEach(v => v.classList.remove("active"));
    document.getElementById("viewProfile").classList.add("active");

    const container = document.getElementById("profileContent");
    container.innerHTML = `<div class="empty-state">Загрузка профиля...</div>`;
    try {
      const u = await api(`/api/users/${targetId}`);
      container.innerHTML = `
        <div class="profile-header">
          <div class="avatar-circle">${escapeHtml(u.nickname[0].toUpperCase())}</div>
          <div style="font-size:20px;font-weight:700;">${escapeHtml(u.nickname)}</div>
          <div style="font-size:14px;color:#888;margin-top:2px;">@${escapeHtml(u.username)} · ID #${u.id}</div>
          <div class="stats-row">
            <div class="stat-box"><span class="stat-num">${u.following}</span><span class="stat-label">Подписки</span></div>
            <div class="stat-box"><span class="stat-num">${u.followers}</span><span class="stat-label">Подписчики</span></div>
            <div class="stat-box"><span class="stat-num">${u.likes}</span><span class="stat-label">Лайки</span></div>
          </div>
          ${currentUser && currentUser.id !== u.id ? `
            <button class="primary-btn" style="max-width:200px;" onclick="toggleFollowProfile(${u.id})">
              ${u.is_following ? 'Отписаться' : 'Подписаться'}
            </button>
          ` : ''}
        </div>
        <div style="font-size:15px;font-weight:600;margin-top:16px;">Видео автора (${u.videos.length})</div>
        <div class="video-grid">
          ${u.videos.map(v => `
            <div class="grid-item">
              <video src="${v.video_url}" muted></video>
            </div>
          `).join("")}
        </div>
      `;
    } catch (e) {
      container.innerHTML = `<div class="empty-state">Профиль не найден</div>`;
    }
  }

  async function toggleFollowProfile(targetId) {
    await api(`/api/users/${targetId}/follow`, { method: "POST" });
    openUserProfile(targetId);
  }

  async function submitAuth(endpoint) {
    const errEl = document.getElementById("authError");
    errEl.textContent = "";
    const username = document.getElementById("authUsername").value;
    const nickname = document.getElementById("authNickname").value;
    const password = document.getElementById("authPassword").value;
    try {
      const data = await api(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, nickname, password })
      });
      token = data.token;
      localStorage.setItem("yt_token", token);
      currentUser = data;
      renderMyProfile();
    } catch (e) {
      errEl.textContent = e.message;
    }
  }

  async function saveProfileChanges() {
    const msgEl = document.getElementById("editProfileMsg");
    msgEl.style.color = "#ff5c7c";
    msgEl.textContent = "";
    const nickname = document.getElementById("editNickname").value;
    const username = document.getElementById("editUsername").value;
    try {
      await api("/api/profile/update", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ nickname, username })
      });
      msgEl.style.color = "#4ade80";
      msgEl.textContent = "Профиль обновлен";
      renderMyProfile();
    } catch (e) {
      msgEl.textContent = e.message;
    }
  }

  function logout() {
    token = "";
    currentUser = null;
    localStorage.removeItem("yt_token");
    renderMyProfile();
  }

  // Settings Modal (with immutable ID & API)
  const settingsModal = document.getElementById("settingsModal");
  document.getElementById("settingsBtn").addEventListener("click", () => {
    const body = document.getElementById("settingsBody");
    if (!currentUser) {
      body.innerHTML = `<p style="color:#aaa;font-size:14px;">Войдите в аккаунт, чтобы увидеть свой постоянный номер и API.</p>`;
    } else {
      body.innerHTML = `
        <div class="input-group">
          <label>Ваш постоянный ID (нельзя изменить)</label>
          <input type="text" class="input-field" value="#${currentUser.id}" readonly>
        </div>
        <div class="input-group">
          <label>Ваш API (нельзя изменить)</label>
          <input type="text" class="input-field" value="${escapeHtml(currentUser.api_key)}" readonly>
        </div>
      `;
    }
    settingsModal.classList.add("open");
  });

  document.getElementById("closeSettingsBtn").addEventListener("click", () => {
    settingsModal.classList.remove("open");
  });

  function escapeHtml(str) {
    if (!str) return "";
    return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }

  init();
</script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def index():
    return HTML_PAGE
