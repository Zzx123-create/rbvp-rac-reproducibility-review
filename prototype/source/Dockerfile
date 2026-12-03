FROM python:3.11-slim

# 避免 Python 生成 .pyc，并让输出立即显示在终端。
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# 项目在容器中的工作目录。
WORKDIR /app

COPY requirements.txt pyproject.toml ./
COPY src ./src

# 安装依赖和当前项目。
RUN python -m pip install --no-cache-dir --upgrade pip setuptools wheel \
    && python -m pip install --no-cache-dir -r requirements.txt \
    && python -m pip install --no-cache-dir -e . --no-build-isolation

# 再复制启动脚本、配置和测试。
COPY run_experiment.py analyze_results.py ./
COPY configs ./configs
COPY tests ./tests

CMD ["python", "run_experiment.py", "--config", "configs/quick.json", "--output", "results_quick"]
