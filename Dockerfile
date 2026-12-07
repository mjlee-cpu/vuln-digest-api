FROM python:3.12-slim
WORKDIR /app
# 한글 폰트와 playwright 실행기(node)에 필요한 libatomic1.
# 한글 폰트: 이미지(PNG) 리포트에 한글이 네모(두부)로 나오지 않게 한다
RUN apt-get update \
    && apt-get install -y --no-install-recommends fonts-noto-cjk libatomic1 \
    && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
RUN pip install --no-cache-dir -r requirements.txt \
    && playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/*
COPY app ./app
# 기본은 대시보드 서버. 일일 작업 pod는 command를 바꿔서 쓴다.
#   python -m app.pipeline   (수집)
#   python -m app.slack      (PNG 만들고 Slack 전송)
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
