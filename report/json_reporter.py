import json
import os
from datetime import datetime


class JSONReporter:
    """취약점을 JSON 파일로 저장"""

    def __init__(self, output_dir="reports"):
        self.output_dir = output_dir
        os.makedirs(self.output_dir, exist_ok=True)

    def generate(self, vulnerabilities, scan_type="scan", filename=None):
        """
        취약점 보고서 생성
        :param vulnerabilities: 취약점 리스트
        :param scan_type: 스캔 타입 ("sqli" 또는 "xss")
        :param filename: 파일명 (None이면 자동 생성)
        """
        if filename is None:
            # 타임스탬프 생성 (초 단위까지)
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"{scan_type}_report_{timestamp}.json"
        
        file_path = os.path.join(self.output_dir, filename)

        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(vulnerabilities, f, indent=4, ensure_ascii=False)

        print(f"[REPORT] JSON report saved → {file_path}")
        return file_path
