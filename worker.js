
// Render-compatible worker.js
// Node.js + Cloudflare D1 REST API + WebSocket

const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { WebSocketServer, WebSocket } = require("ws");

const PORT = process.env.PORT || 3000;
const COOKIE = "kkung_session";
const ROOT = __dirname;

const ACCOUNT_ID = process.env.CF_ACCOUNT_ID;
const DATABASE_ID = process.env.CF_D1_DATABASE_ID;
const API_TOKEN = process.env.CF_API_TOKEN;

function json(res, status, data, headers = {}) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...headers
  });
  res.end(JSON.stringify(data));
}

function cookie(req) {
  const raw = req.headers.cookie || "";
  const item = raw.split(";").find(x => x.trim().startsWith(COOKIE + "="));
  return item ? decodeURIComponent(item.trim().slice(COOKIE.length + 1)) : "";
}

function setCookie(token, age, req) {
  const secure = (req.headers["x-forwarded-proto"] || "").includes("https");
  return `${COOKIE}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${age}${secure ? "; Secure" : ""}`;
}

function hash(text) {
  return crypto.createHash("sha256").update(text).digest("base64url");
}

function randomToken() {
  return crypto.randomBytes(32).toString("base64url");
}

function passwordHash(password, salt) {
  return new Promise((resolve, reject) => {
    crypto.pbkdf2(password, salt, 150000, 32, "sha256",
      (err, key) => err ? reject(err) : resolve(key.toString("base64url")));
  });
}

async function readBody(req) {
  let raw = "";
  for await (const chunk of req) {
    raw += chunk;
    if (raw.length > 20000) throw new Error("요청이 너무 커.");
  }
  try { return JSON.parse(raw); } catch { return null; }
}

async function d1(sql, params = []) {
  if (!ACCOUNT_ID || !DATABASE_ID || !API_TOKEN)
    throw new Error("Cloudflare D1 환경 변수가 없어.");

  const url =
    `https://api.cloudflare.com/client/v4/accounts/${ACCOUNT_ID}/d1/database/${DATABASE_ID}/query`;

  const response = await fetch(url, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${API_TOKEN}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({ sql, params })
  });

  const data = await response.json();

  if (!response.ok || !data.success)
    throw new Error(data.errors?.[0]?.message || "D1 연결 실패");

  return data.result?.[0]?.results || [];
}

async function first(sql, params = []) {
  const rows = await d1(sql, params);
  return rows[0] || null;
}

async function currentUser(req) {
  const token = cookie(req);
  if (!token) return null;

  return first(
    `SELECT u.id,u.username,u.nickname
     FROM sessions s JOIN users u ON u.id=s.user_id
     WHERE s.token_hash=? AND s.expires_at>? LIMIT 1`,
    [hash(token), Date.now()]
  );
}

async function api(req, res, url) {
  try {
    if (!ACCOUNT_ID || !DATABASE_ID || !API_TOKEN)
      return json(res, 503, { error: "D1 환경 변수를 확인해 줘." });

    if (url.pathname === "/api/config" && req.method === "GET") {
      await first("SELECT 1 FROM users LIMIT 1");
      return json(res, 200, { authEnabled: true, ready: true });
    }

    if (url.pathname === "/api/me" && req.method === "GET")
      return json(res, 200, { user: await currentUser(req) });

    if (url.pathname === "/api/logout" && req.method === "POST") {
      const token = cookie(req);
      if (token)
        await d1("DELETE FROM sessions WHERE token_hash=?", [hash(token)]);

      return json(res, 200, { ok: true }, {
        "Set-Cookie": setCookie("", 0, req)
      });
    }

    if (url.pathname === "/api/register" || url.pathname === "/api/login") {
      if (req.method !== "POST")
        return json(res, 405, { error: "POST 요청만 가능해." });

      const data = await readBody(req);

      if (!data || typeof data.username !== "string" ||
          typeof data.password !== "string")
        return json(res, 400, { error: "아이디와 비밀번호를 입력해 줘." });

      const username = data.username.trim().toLowerCase();
      const password = data.password;

      if (!/^[a-z0-9_]{3,16}$/.test(username))
        return json(res, 400, { error: "아이디는 영문 소문자·숫자·_로 3~16자야." });

      if (password.length < 10 || password.length > 64)
        return json(res, 400, { error: "비밀번호는 10~64자로 만들어 줘." });

      let user;

      if (url.pathname === "/api/register") {
        const nickname = typeof data.nickname === "string"
          ? data.nickname.trim() : "";

        if (nickname.length < 2 || nickname.length > 10)
          return json(res, 400, { error: "닉네임은 2~10자로 정해 줘." });

        const salt = randomToken();
        const password_hash = await passwordHash(password, salt);
        const id = crypto.randomUUID();

        try {
          await d1(
            `INSERT INTO users
            (id,username,nickname,password_salt,password_hash,created_at)
            VALUES (?,?,?,?,?,?)`,
            [id, username, nickname, salt, password_hash, Date.now()]
          );
        } catch {
          return json(res, 409, { error: "이미 사용 중인 아이디야." });
        }

        user = { id, username, nickname };
      } else {
        const row = await first(
          "SELECT * FROM users WHERE username=? LIMIT 1",
          [username]
        );

        if (!row || await passwordHash(password, row.password_salt) !== row.password_hash)
          return json(res, 401, { error: "아이디나 비밀번호를 확인해 줘." });

        user = {
          id: row.id,
          username: row.username,
          nickname: row.nickname
        };
      }

      const token = randomToken();

      await d1(
        `INSERT INTO sessions
        (token_hash,user_id,expires_at,created_at)
        VALUES (?,?,?,?)`,
        [hash(token), user.id, Date.now() + 30 * 86400000, Date.now()]
      );

      return json(res, 200, { user }, {
        "Set-Cookie": setCookie(token, 30 * 86400, req)
      });
    }

    return json(res, 404, { error: "요청을 찾을 수 없어." });

  } catch (err) {
    console.error(err);
    return json(res, 500, { error: err.message });
  }
}

const mime = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".mp3": "audio/mpeg",
  ".svg": "image/svg+xml"
};

function staticFile(req, res, url) {
  let name;

  try {
    name = decodeURIComponent(url.pathname);
  } catch {
    res.writeHead(400);
    return res.end("Bad request");
  }

  if (name === "/") name = "/index.html";

  const file = path.resolve(ROOT, "." + name);

  if (!file.startsWith(ROOT + path.sep)) {
    res.writeHead(403);
    return res.end("Forbidden");
  }

  fs.stat(file, (err, stat) => {
    if (err || !stat.isFile()) {
      res.writeHead(404);
      return res.end("Not found");
    }

    res.writeHead(200, {
      "Content-Type": mime[path.extname(file)] || "application/octet-stream"
    });

    fs.createReadStream(file).pipe(res);
  });
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || "localhost"}`);

  if (url.pathname.startsWith("/api/"))
    return api(req, res, url);

  if (req.method !== "GET" && req.method !== "HEAD") {
    res.writeHead(405);
    return res.end();
  }

  staticFile(req, res, url);
});

// Render WebSocket relay
const wss = new WebSocketServer({ noServer: true });
const peers = new Map();
const rooms = new Map();

function send(ws, data) {
  if (ws.readyState === WebSocket.OPEN)
    ws.send(JSON.stringify(data));
}

function broadcast(room, data) {
  for (const id of room.keys()) {
    const peer = peers.get(id);
    if (peer) send(peer.ws, data);
  }
}

function leave(id, name) {
  const room = rooms.get(name);
  if (!room) return;

  room.delete(id);
  peers.get(id)?.rooms.delete(name);

  broadcast(room, { t: "left", room: name, peer: id });

  if (!room.size) rooms.delete(name);
}

wss.on("connection", ws => {
  const id = crypto.randomUUID().replace(/-/g, "");
  const peer = { ws, rooms: new Set() };

  peers.set(id, peer);
  send(ws, { t: "hello", id });

  ws.on("message", raw => {
    if (raw.length > 65536) return;

    let msg;
    try { msg = JSON.parse(raw.toString()); }
    catch { return; }

    if (msg.t === "ping") {
      send(ws, { t: "pong" });
      return;
    }

    if (msg.t === "join" &&
        typeof msg.room === "string" &&
        msg.room.length <= 80) {

      let room = rooms.get(msg.room);

      if (!room) rooms.set(msg.room, room = new Map());

      room.set(id, room.get(id) || {});
      peer.rooms.add(msg.room);

      send(ws, {
        t: "snap",
        room: msg.room,
        peers: Object.fromEntries(room)
      });
      return;
    }

    if (msg.t === "pres" &&
        typeof msg.room === "string" &&
        peer.rooms.has(msg.room)) {

      const room = rooms.get(msg.room);
      if (!room) return;

      const old = room.get(id) || {};
      const patch = msg.patch || {};

      for (const [key, value] of Object.entries(patch)) {
        if (value === null) delete old[key];
        else old[key] = value;
      }

      room.set(id, old);

      broadcast(room, {
        t: "p",
        room: msg.room,
        peer: id,
        patch
      });
    }

    if (msg.t === "leave" && typeof msg.room === "string")
      leave(id, msg.room);
  });

  ws.on("close", () => {
    for (const name of [...peer.rooms]) leave(id, name);
    peers.delete(id);
  });
});

server.on("upgrade", (req, socket, head) => {
  wss.handleUpgrade(req, socket, head, ws => {
    wss.emit("connection", ws, req);
  });
});

server.listen(PORT, "0.0.0.0", () => {
  console.log("꿍의 피구 Render 서버 실행:", PORT);
});
