"""适合 PyCharm 直接点击运行的统计绘图入口。"""

import sys
from pathlib import Path


SRC = str(Path(__file__).resolve().parent / "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from ssi_rac.analyze import main


if __name__ == "__main__":
    main()
