"""适合 PyCharm 直接点击运行的实验入口。

优先加载本项目 ``src``，防止电脑中残留的旧版可编辑安装被误用。设置
PYTHONPATH 还会被硬撤销子进程继承，保证主进程与子进程使用同一代码。
"""

import os
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent
SRC = str(ROOT / "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)
os.environ["PYTHONPATH"] = os.pathsep.join(
    [SRC, os.environ.get("PYTHONPATH", "")]
).rstrip(os.pathsep)

from ssi_rac.experiments import main


if __name__ == "__main__":
    main()
