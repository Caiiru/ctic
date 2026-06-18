const express = require("express");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { execFile } = require("child_process");

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || "0.0.0.0";
const AUTH_REQUIRED = true;
const AUTH_COOKIE_NAME = "nas_session";
const AUTH_SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const AUTH_ALLOWED_GROUPS = ["admins", "gestores", "artistas", "devs", "som"];
const AUTH_ROLE_PRIORITY = ["admins", "gestores", "artistas", "devs", "som"];
const PAM_HELPER_PATH = path.join(__dirname, "auth", "pam_auth.py");
const AUTH_LOG_PATH = path.join(__dirname, "logs", "auth.log");
const TEXT_FILE_EXTENSIONS = new Set([
    ".txt",
    ".md",
    ".markdown",
    ".json",
    ".jsonl",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".css",
    ".html",
    ".htm",
    ".xml",
    ".csv",
    ".tsv",
    ".yml",
    ".yaml",
    ".ini",
    ".conf",
    ".env",
    ".log",
    ".sh",
    ".py",
    ".rb",
    ".java",
    ".c",
    ".h",
    ".cpp",
    ".hpp",
    ".go",
    ".rs",
    ".sql",
    ".bat",
    ".ps1",
    ".toml",
]);
const sessions = new Map();

// Caminho da pasta compartilhada pelo Samba
const NAS_ROOT = path.resolve(process.env.NAS_PATH || "/srv/NAS_Assets");

app.use(express.json());
app.get("/login", (req, res) => {
    if (!AUTH_REQUIRED) {
        return res.redirect("/");
    }

    if (getSessionUser(req)) {
        return res.redirect("/");
    }

    res.sendFile(path.join(__dirname, "public", "login.html"));
});

app.get("/login.html", (req, res) => {
    if (!AUTH_REQUIRED) {
        return res.redirect("/");
    }

    if (getSessionUser(req)) {
        return res.redirect("/");
    }

    res.sendFile(path.join(__dirname, "public", "login.html"));
});

app.post("/api/auth/login", async (req, res) => {
    try {
        if (!AUTH_REQUIRED) {
            return res.json({ username: "convidado", role: "guest", groups: [] });
        }

        const username = String(req.body.username || "").trim();
        const password = String(req.body.password || "");

        logAuthEvent("login_attempt", {
            username,
            remoteAddress: req.ip,
            userAgent: String(req.headers["user-agent"] || ""),
        });

        if (!username || !password) {
            logAuthEvent("login_rejected", {
                username,
                reason: "missing_credentials",
            });
            return res.status(400).json({ error: "Informe usuário e senha" });
        }

        if (!isSafeUsername(username)) {
            logAuthEvent("login_rejected", {
                username,
                reason: "invalid_username",
            });
            return res.status(400).json({ error: "Usuário inválido" });
        }

        const authenticated = await authenticateWithPam(username, password);

        logAuthEvent("pam_result", {
            username,
            authenticated,
        });

        if (!authenticated) {
            logAuthEvent("login_rejected", {
                username,
                reason: "pam_failed",
            });
            return res.status(401).json({ error: "Usuário ou senha inválidos" });
        }

        const groups = await getUserGroups(username);
        const allowedGroups = groups.filter((group) => AUTH_ALLOWED_GROUPS.includes(group));

        if (!allowedGroups.length) {
            logAuthEvent("login_rejected", {
                username,
                reason: "group_not_allowed",
                groups,
            });
            return res.status(403).json({ error: "Usuário sem permissão para acessar o NAS" });
        }

        const role = resolveRole(allowedGroups);
        const sessionToken = crypto.randomBytes(32).toString("hex");

        sessions.set(sessionToken, {
            username,
            role,
            groups: allowedGroups,
            expiresAt: Date.now() + AUTH_SESSION_TTL_MS,
        });

        setSessionCookie(res, sessionToken);
        logAuthEvent("login_success", {
            username,
            role,
            groups: allowedGroups,
        });
        res.json({ username, role, groups: allowedGroups });
    } catch (err) {
        console.error(err);
        logAuthEvent("login_error", {
            username: String(req.body?.username || ""),
            error: err.message,
        });
        res.status(500).json({ error: "Erro ao autenticar usuário" });
    }
});

app.post("/api/auth/logout", (req, res) => {
    if (!AUTH_REQUIRED) {
        return res.json({ message: "Autenticação desativada" });
    }

    const sessionToken = getSessionToken(req);

    if (sessionToken) {
        sessions.delete(sessionToken);
    }

    clearSessionCookie(res);
    res.json({ message: "Sessão encerrada" });
});

app.get("/api/auth/me", (req, res) => {
    if (!AUTH_REQUIRED) {
        return res.json({ username: "convidado", role: "guest", groups: [] });
    }

    const sessionUser = getSessionUser(req);

    if (!sessionUser) {
        return res.status(401).json({ error: "Não autenticado" });
    }

    res.json(sessionUser);
});

app.use((req, res, next) => {
    if (!AUTH_REQUIRED) {
        req.user = {
            username: "convidado",
            role: "guest",
            groups: [],
        };

        return next();
    }

    if (
        req.path.startsWith("/api/auth/") ||
        req.path === "/login" ||
        req.path === "/login.html"
    ) {
        return next();
    }

    const sessionUser = getSessionUser(req);

    if (!sessionUser) {
        if (req.path.startsWith("/api/")) {
            return res.status(401).json({ error: "Autenticação necessária" });
        }

        return res.redirect("/login");
    }

    req.user = sessionUser;
    next();
});

app.use(express.static("public", { index: false }));

app.get("/", (req, res) => {
    res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.get("/index.html", (req, res) => {
    res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.get("/api/nas", async (req, res) => {
    try {
        const relativePath = normalizeRelativePath(req.query.path || "");
        const currentPath = resolveInsideRoot(relativePath);

        const items = await fs.promises.readdir(currentPath, {
            withFileTypes: true,
        });

        const files = await Promise.all(
            items.map(async (item) => {
                const fullPath = path.join(currentPath, item.name);

                try {
                    const stats = await fs.promises.stat(fullPath);

                    return {
                        name: item.name,
                        path: toRelativePath(fullPath),
                        type: item.isDirectory() ? "Pasta" : "Arquivo",
                        size: item.isDirectory()
                            ? "-"
                            : formatBytes(stats.size),
                        isDirectory: item.isDirectory(),
                        isText: item.isDirectory() ? false : isTextFile(fullPath),
                        modified: stats.mtime,
                    };
                } catch {
                    return null;
                }
            })
        );

        // Espaço do disco
        execFile("df", ["-h", currentPath], (error, stdout) => {
            if (error) {
                return res.status(500).json({
                    error: "Erro ao obter informações do disco",
                });
            }

            const lines = stdout.trim().split("\n");

            if (lines.length < 2) {
                return res.status(500).json({
                    error: "Saída inválida do comando df",
                });
            }

            const parts = lines[1].split(/\s+/);

            const diskInfo = {
                filesystem: parts[0],
                total: parts[1],
                used: parts[2],
                available: parts[3],
                usagePercent: parseInt(parts[4].replace("%", "")),
                mountPoint: parts[5],
            };

            res.json({
                currentPath: toRelativePath(currentPath),
                parentPath: getParentPath(relativePath),
                disk: diskInfo,
                files: files.filter(Boolean),
            });
        });
    } catch (err) {
        console.error(err);

        res.status(500).json({
            error: "Erro ao acessar diretório NAS",
        });
    }
});

app.post("/api/folders", async (req, res) => {
    try {
        const parentPath = normalizeRelativePath(req.body.path || "");
        const folderName = String(req.body.name || "").trim();

        if (!folderName) {
            return res.status(400).json({ error: "Informe o nome da pasta" });
        }

        if (folderName.includes(path.sep) || folderName.includes("..")) {
            return res.status(400).json({ error: "Nome de pasta inválido" });
        }

        const targetFolder = resolveInsideRoot(path.join(parentPath, folderName));
        await fs.promises.mkdir(targetFolder, { recursive: false });

        res.status(201).json({ message: "Pasta criada com sucesso" });
    } catch (err) {
        console.error(err);

        if (err.code === "EEXIST") {
            return res.status(409).json({ error: "A pasta já existe" });
        }

        res.status(500).json({ error: "Erro ao criar pasta" });
    }
});

app.put("/api/items/rename", async (req, res) => {
    try {
        const currentPath = normalizeRelativePath(req.body.path || "");
        const newName = String(req.body.newName || "").trim();

        if (!newName) {
            return res.status(400).json({ error: "Informe o novo nome" });
        }

        if (newName.includes(path.sep) || newName.includes("..")) {
            return res.status(400).json({ error: "Nome inválido" });
        }

        const sourcePath = resolveInsideRoot(currentPath);
        const destinationPath = resolveInsideRoot(path.join(path.posix.dirname(currentPath), newName));

        await fs.promises.rename(sourcePath, destinationPath);

        res.json({ message: "Item renomeado com sucesso" });
    } catch (err) {
        console.error(err);

        if (err.code === "ENOENT") {
            return res.status(404).json({ error: "Item não encontrado" });
        }

        if (err.code === "EEXIST") {
            return res.status(409).json({ error: "Já existe um item com esse nome" });
        }

        res.status(500).json({ error: "Erro ao renomear item" });
    }
});

app.delete("/api/items", async (req, res) => {
    try {
        const relativePath = normalizeRelativePath(req.body.path || "");

        if (!relativePath) {
            return res.status(400).json({ error: "Informe um caminho válido" });
        }

        const targetPath = resolveInsideRoot(relativePath);
        await fs.promises.rm(targetPath, { recursive: true, force: false });

        res.json({ message: "Item removido com sucesso" });
    } catch (err) {
        console.error(err);

        if (err.code === "ENOENT") {
            return res.status(404).json({ error: "Item não encontrado" });
        }

        if (err.code === "ENOTEMPTY") {
            return res.status(409).json({ error: "A pasta não está vazia" });
        }

        res.status(500).json({ error: "Erro ao remover item" });
    }
});

app.get("/api/files/content", async (req, res) => {
    try {
        const relativePath = normalizeRelativePath(req.query.path || "");

        if (!relativePath) {
            return res.status(400).json({ error: "Informe um arquivo válido" });
        }

        const filePath = resolveInsideRoot(relativePath);
        const stats = await fs.promises.stat(filePath);

        if (stats.isDirectory()) {
            return res.status(400).json({ error: "Selecione um arquivo, não uma pasta" });
        }

        if (!isTextFile(filePath)) {
            return res.status(400).json({ error: "Esse arquivo não é editável no navegador" });
        }

        const content = await fs.promises.readFile(filePath, "utf8");

        res.json({
            path: relativePath,
            name: path.posix.basename(relativePath),
            content,
            size: stats.size,
            modified: stats.mtime,
        });
    } catch (err) {
        console.error(err);

        if (err.code === "ENOENT") {
            return res.status(404).json({ error: "Arquivo não encontrado" });
        }

        res.status(500).json({ error: "Erro ao ler o arquivo" });
    }
});

app.get("/api/download", async (req, res) => {
    try {
        const relativePath = normalizeRelativePath(req.query.path || "");

        if (!relativePath) {
            return res.status(400).json({ error: "Informe um caminho válido" });
        }

        const targetPath = resolveInsideRoot(relativePath);
        const stats = await fs.promises.stat(targetPath);
        const downloadName = path.posix.basename(relativePath) || "nas-export";

        if (stats.isDirectory()) {
            res.setHeader("Content-Type", "application/gzip");
            res.setHeader("Content-Disposition", `attachment; filename="${downloadName}.tar.gz"`);

            const tarProcess = execFile("tar", ["-czf", "-", "-C", targetPath, "."]);

            tarProcess.stdout.pipe(res);

            tarProcess.on("error", (error) => {
                console.error(error);
                if (!res.headersSent) {
                    res.status(500).json({ error: "Erro ao gerar o download da pasta" });
                } else {
                    res.destroy(error);
                }
            });

            tarProcess.on("close", (code) => {
                if (code !== 0 && !res.headersSent) {
                    res.status(500).json({ error: "Erro ao compactar a pasta" });
                }
            });

            return;
        }

        res.download(targetPath, downloadName, (err) => {
            if (err) {
                console.error(err);
                if (!res.headersSent) {
                    res.status(500).json({ error: "Erro ao baixar o arquivo" });
                }
            }
        });
    } catch (err) {
        console.error(err);

        if (err.code === "ENOENT") {
            return res.status(404).json({ error: "Item não encontrado" });
        }

        res.status(500).json({ error: "Erro ao preparar o download" });
    }
});

app.put("/api/files/content", async (req, res) => {
    try {
        const relativePath = normalizeRelativePath(req.body.path || "");
        const content = String(req.body.content ?? "");

        if (!relativePath) {
            return res.status(400).json({ error: "Informe um arquivo válido" });
        }

        const filePath = resolveInsideRoot(relativePath);
        const stats = await fs.promises.stat(filePath);

        if (stats.isDirectory()) {
            return res.status(400).json({ error: "Selecione um arquivo, não uma pasta" });
        }

        if (!isTextFile(filePath)) {
            return res.status(400).json({ error: "Esse arquivo não pode ser editado no navegador" });
        }

        await fs.promises.writeFile(filePath, content, "utf8");

        res.json({ message: "Arquivo salvo com sucesso" });
    } catch (err) {
        console.error(err);

        if (err.code === "ENOENT") {
            return res.status(404).json({ error: "Arquivo não encontrado" });
        }

        res.status(500).json({ error: "Erro ao salvar o arquivo" });
    }
});

app.use((err, req, res, next) => {
    if (err instanceof SyntaxError && err.status === 400 && "body" in err) {
        return res.status(400).json({ error: "JSON inválido no corpo da requisição" });
    }

    next(err);
});

function formatBytes(bytes) {
    const units = ["B", "KB", "MB", "GB", "TB"];

    let size = bytes;
    let unit = 0;

    while (size >= 1024 && unit < units.length - 1) {
        size /= 1024;
        unit++;
    }

    return `${size.toFixed(2)} ${units[unit]}`;
}

function normalizeRelativePath(inputPath) {
    const normalized = String(inputPath || "").replace(/\\/g, "/").replace(/^\/+/, "");

    if (!normalized) {
        return "";
    }

    const resolved = path.posix.normalize(normalized);

    if (resolved === ".") {
        return "";
    }

    if (resolved.startsWith("..")) {
        throw new Error("Caminho inválido");
    }

    return resolved;
}

function resolveInsideRoot(relativePath) {
    const targetPath = path.resolve(NAS_ROOT, relativePath || ".");

    if (targetPath !== NAS_ROOT && !targetPath.startsWith(`${NAS_ROOT}${path.sep}`)) {
        throw new Error("Caminho fora da raiz do NAS");
    }

    return targetPath;
}

function toRelativePath(fullPath) {
    const relativePath = path.relative(NAS_ROOT, fullPath);
    return relativePath ? relativePath.split(path.sep).join("/") : "";
}

function getParentPath(relativePath) {
    if (!relativePath) {
        return "";
    }

    const parentPath = path.posix.dirname(relativePath);
    return parentPath === "." ? "" : parentPath;
}

function isTextFile(filePath) {
    const extension = path.extname(filePath).toLowerCase();
    return TEXT_FILE_EXTENSIONS.has(extension);
}

function logAuthEvent(event, details) {
    const entry = {
        timestamp: new Date().toISOString(),
        event,
        ...details,
    };

    try {
        fs.mkdirSync(path.dirname(AUTH_LOG_PATH), { recursive: true });
        fs.appendFileSync(AUTH_LOG_PATH, `${JSON.stringify(entry)}\n`, "utf8");
    } catch (error) {
        console.error("Falha ao gravar log de autenticação:", error);
    }
}

function getSessionToken(req) {
    const cookieHeader = String(req.headers.cookie || "");

    if (!cookieHeader) {
        return null;
    }

    const cookies = cookieHeader.split(";").map((item) => item.trim());
    const sessionCookie = cookies.find((item) => item.startsWith(`${AUTH_COOKIE_NAME}=`));

    if (!sessionCookie) {
        return null;
    }

    return decodeURIComponent(sessionCookie.slice(AUTH_COOKIE_NAME.length + 1));
}

function getSessionUser(req) {
    const sessionToken = getSessionToken(req);

    if (!sessionToken) {
        return null;
    }

    const session = sessions.get(sessionToken);

    if (!session) {
        return null;
    }

    if (session.expiresAt <= Date.now()) {
        sessions.delete(sessionToken);
        return null;
    }

    return {
        username: session.username,
        role: session.role,
        groups: session.groups,
    };
}

function setSessionCookie(res, sessionToken) {
    const expires = new Date(Date.now() + AUTH_SESSION_TTL_MS).toUTCString();

    res.setHeader("Set-Cookie", [
        `${AUTH_COOKIE_NAME}=${encodeURIComponent(sessionToken)}; HttpOnly; Path=/; SameSite=Lax; Expires=${expires}`,
    ]);
}

function clearSessionCookie(res) {
    res.setHeader("Set-Cookie", [
        `${AUTH_COOKIE_NAME}=; HttpOnly; Path=/; SameSite=Lax; Expires=Thu, 01 Jan 1970 00:00:00 GMT`,
    ]);
}

function isSafeUsername(username) {
    return /^[a-zA-Z0-9._-]+$/.test(username);
}

function resolveRole(groups) {
    for (const role of AUTH_ROLE_PRIORITY) {
        if (groups.includes(role)) {
            return role;
        }
    }

    return groups[0] || "user";
}

function authenticateWithPam(username, password) {
    return new Promise((resolve, reject) => {
        const child = execFile("python3", [PAM_HELPER_PATH, username], (error, stdout, stderr) => {
            if (error) {
                if (typeof error.code === "number") {
                    logAuthEvent("pam_denied", {
                        username,
                        exitCode: error.code,
                        stderr: String(stderr || "").trim(),
                    });
                    return resolve(false);
                }

                return reject(error);
            }

            logAuthEvent("pam_allowed", {
                username,
                stdout: String(stdout || "").trim(),
                stderr: String(stderr || "").trim(),
            });
            resolve(true);
        });

        child.stdin.end(password);
    });
}

function getUserGroups(username) {
    return new Promise((resolve, reject) => {
        execFile("id", ["-nG", username], (error, stdout) => {
            if (error) {
                return reject(error);
            }

            const groups = String(stdout)
                .trim()
                .split(/\s+/)
                .filter(Boolean);

            resolve(groups);
        });
    });
}

app.listen(PORT, () => {
    console.log(`Servidor rodando em http://${HOST}:${PORT}`);
    console.log(`Raiz do NAS: ${NAS_ROOT}`);
});