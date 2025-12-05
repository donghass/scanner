import os
from datetime import datetime
from jinja2 import Environment, FileSystemLoader


class HTMLReporter:
    """취약점을 HTML 리포트로 생성"""

    def __init__(self, template_dir=None, output_dir="reports"):
        self.output_dir = output_dir
        os.makedirs(self.output_dir, exist_ok=True)

        # 템플릿 디렉토리 경로 자동 감지
        if template_dir is None:
            current_dir = os.path.dirname(os.path.abspath(__file__))
            template_dir = os.path.join(current_dir, "templates")
        
        self.env = Environment(loader=FileSystemLoader(template_dir))
        self.template = self.env.get_template("report_template.html")

    def generate(self, vulnerabilities, scan_type="scan", filename=None):
        """
        취약점 HTML 보고서 생성
        :param vulnerabilities: 취약점 리스트
        :param scan_type: 스캔 타입 ("sqli" 또는 "xss")
        :param filename: 파일명 (None이면 자동 생성)
        """
        if filename is None:
            # 타임스탬프 생성 (초 단위까지)
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"{scan_type}_report_{timestamp}.html"
        
        file_path = os.path.join(self.output_dir, filename)

        html = self.template.render(vulnerabilities=vulnerabilities)

        with open(file_path, "w", encoding="utf-8") as f:
            f.write(html)

        print(f"[REPORT] HTML report saved → {file_path}")
        return file_path
