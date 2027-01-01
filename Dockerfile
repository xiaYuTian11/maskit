# ==========================================
# 阶段 1: 前端静态资源构建（在原生构建架构上执行，避免 QEMU 模拟导致死锁或极度降频）
# ==========================================
FROM --platform=$BUILDPLATFORM node:24-alpine AS frontend-builder
WORKDIR /build/frontend

COPY frontend/package*.json ./
# 只认 lockfile：回退到 npm install 会让镜像内依赖与仓库锁定版本漂移
RUN npm ci --prefer-offline

COPY frontend/ ./
RUN npm run build

# ==========================================
# 阶段 1b: 原生热路径内核（maskit-core，C ABI cdylib）
# 按目标架构原生编译（纯 Rust，无 C/C++ 外部依赖，零后台线程），
# 只拷 Cargo.toml/Cargo.lock/src，避免把宿主 target/ 带进构建层。
# ==========================================
FROM --platform=$TARGETPLATFORM rust:1-slim-bookworm AS native-builder
WORKDIR /build
COPY crates/maskit-core/Cargo.toml crates/maskit-core/Cargo.lock ./
COPY crates/maskit-core/src ./src
RUN cargo build --release --locked && test -s target/release/libmaskit_core.so

# ==========================================
# 阶段 2: Python 核心脱敏代理引擎与 Web 控制台
# ==========================================
FROM python:3.13-slim AS runner

WORKDIR /app

# MASKIT_PANEL_HOST=0.0.0.0 会让引擎进入「远程模式」：Host 校验放开、Origin 同源校验，
# 面板 API 仍必须带 X-Shield-Token。生产部署请设置 MASKIT_PANEL_TOKEN（≥16 位），
# 否则每次启动随机生成并打印到容器日志（docker logs maskit）。
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    LLM_SHIELD_DATA_DIR=/data \
    MASKIT_WEB_DIST=/app/web_dist \
    MASKIT_PANEL_HOST=0.0.0.0 \
    MASKIT_LISTEN_HOST=0.0.0.0

# 运行时系统工具：net-tools（端口占用探测）、procps（进程识别）、curl（HEALTHCHECK）
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    net-tools \
    procps \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 1001 --create-home --home-dir /home/maskit maskit \
    && mkdir -p /data && chown maskit:maskit /data

# 安装 Python 核心依赖
COPY requirements.txt requirements-ocr.txt ./
RUN pip install --no-cache-dir -r requirements.txt -r requirements-ocr.txt

# 拷贝核心引擎文件（.dockerignore 已排除本机事件库 / token / 配置备份）
COPY engine/ ./
# 原生加速内核：放 /app/native/（native_core._candidate_paths 覆盖此目录）；
# 万一某架构缺库或 ABI 不符，加载器自动回退纯 Python，绝不影响启动与脱敏。
COPY --from=native-builder /build/target/release/libmaskit_core.so /app/native/libmaskit_core.so

# 占位符 Skill 包：`GET /api/skill/bundle` 的数据源（源码态在 engine/ 的上一级，
# 容器里 engine/ 已拷成 /app/*，所以包落在 /app/agent-bundle/maskit-placeholders）。
# 漏了这行不影响启动、不影响脱敏，只让容器部署的“下载 Skill 包”恒 500 ——
# 属于“只有用户点了才知道”的缺口，由 tests/test_placeholder_skill.py 静态钉住。
COPY agent-bundle/ ./agent-bundle/

# 从阶段 1 拷贝构建好的前端静态页面到 web_dist
COPY --from=frontend-builder /build/frontend/dist /app/web_dist

# 持久化数据目录（config.json / 事件库 / mitmproxy CA 证书）
VOLUME ["/data"]

# 5801: Web 控制面板 API / UI
# 18701-18711: 默认各模型反向代理端口（compose 里按需映射）
EXPOSE 5801 18701 18702 18703 18704 18705 18706 18707 18708 18709 18710 18711

# /healthz 不需要 token，只回存活状态
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:5801/healthz || exit 1

# 非 root 运行：面板可改上游/注入头，容器逃逸面越小越好
USER maskit

# Docker secrets are mounted as files (for example /run/secrets/maskit_panel_token).
# Read the file only at process start; the value is never copied into an image layer.
# An environment token remains supported for simple deployments and CI smoke tests.
CMD ["sh", "-c", "if [ -n \"${MASKIT_PANEL_TOKEN_FILE:-}\" ]; then if [ ! -r \"$MASKIT_PANEL_TOKEN_FILE\" ]; then echo 'MASKIT_PANEL_TOKEN_FILE is not readable' >&2; exit 1; fi; export MASKIT_PANEL_TOKEN=\"$(tr -d '\\r\\n' < \"$MASKIT_PANEL_TOKEN_FILE\")\"; fi; exec python engine_entry.py"]
