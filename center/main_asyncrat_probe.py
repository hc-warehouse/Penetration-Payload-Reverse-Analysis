"""中心侧 AsyncRAT 配置版本探针入口。"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from center.probes.asyncrat import collect_facts


def main():
    sys.stdout.reconfigure(encoding='utf-8')
    parser = argparse.ArgumentParser(
        description='静态解析 AsyncRAT 样本的加密配置，输出版本识别 facts。'
    )
    parser.add_argument('--sample', required=True, help='AsyncRAT 客户端样本路径')
    parser.add_argument('--out', help='可选 facts JSON 输出路径')
    args = parser.parse_args()
    facts = collect_facts(args.sample)
    text = json.dumps(facts, ensure_ascii=False, indent=2) + '\n'
    if args.out:
        output_path = Path(args.out)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(text, encoding='utf-8')
    else:
        print(text)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
