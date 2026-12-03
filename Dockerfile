FROM python:3.12-slim AS simulator-build

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential cmake \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY CMakeLists.txt ./
COPY include/ ./include/
COPY src/ ./src/
RUN cmake -S . -B /build -DCMAKE_BUILD_TYPE=Release -DCYBERGUARD_BUILD_TESTS=OFF \
    && cmake --build /build --target CyberGuard --parallel

FROM python:3.12-slim

WORKDIR /app
COPY backend/ ./backend/
COPY examples/ ./examples/
COPY requirements-ml.txt ./
RUN pip install --no-cache-dir -r requirements-ml.txt
COPY --from=simulator-build /build/CyberGuard ./build/CyberGuard

ENV PYTHONPATH=/app/backend \
    CYBERGUARD_HOST=0.0.0.0 \
    CYBERGUARD_DATA_DIR=/var/data/cyberguard \
    CYBERGUARD_EXECUTABLE=/app/build/CyberGuard

EXPOSE 8000
CMD ["python", "backend/server.py"]
