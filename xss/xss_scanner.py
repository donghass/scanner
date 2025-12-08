# xss/xss_scanner.py

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from xss.xss_http_client import HTTPClient
from xss.xss_detector import XSSDetector
from xss.xss_payloads import XSS_QUICK_PAYLOADS, XSS_PAYLOADS
from bs4 import BeautifulSoup
import time


class XSSScanner:
    """
    XSS (Cross-Site Scripting) 전용 스캐너
    - XSS 취약점만 탐지
    - 독립적으로 실행 가능
    """

    def __init__(self, session_manager=None, quick_mode=True):
        self.http_client = HTTPClient(session_manager=session_manager)
        self.xss_detector = XSSDetector()
        self.quick_mode = quick_mode
        self.vulnerabilities = []
        self.vulnerable_params = set()

    def analyze_vulnerability_cause(self, payload, response_body, param, detection_result=None):
        """XSS 취약점 원인 분석"""
        causes = []
        
        if detection_result:
            if detection_result.get("executable"):
                causes.append("실제 스크립트 실행 가능 (실제 공격 가능)")
            else:
                causes.append("페이로드 반영됨 (컨텍스트 확인 필요)")
            
            context = detection_result.get("context", "")
            if context == "script_tag":
                causes.append("HTML <script> 태그 내부에 반영됨")
            elif context.startswith("event_handler"):
                causes.append(f"이벤트 핸들러 ({context.split('_')[-1]})에 반영됨")
            elif context.startswith("attribute"):
                causes.append(f"HTML 속성 ({context.split('_')[-1]})에 반영됨")
            elif context == "json_response":
                json_path = detection_result.get("json_path", "")
                if json_path:
                    causes.append(f"JSON 응답의 {json_path} 필드에 반영됨")
                else:
                    causes.append("JSON 응답에 반영됨 (프론트엔드에서 innerHTML 사용 시 실행 가능)")
            return causes
        
        # Fallback 분석
        if payload in response_body:
            causes.append("페이로드가 필터링 없이 그대로 반영됨")
        
        try:
            soup = BeautifulSoup(response_body, 'html.parser')
            for script in soup.find_all('script'):
                if payload in str(script.string or ''):
                    causes.append("HTML <script> 태그 내부에 반영됨")
                    causes.append("스크립트 실행 가능 (실제 공격 가능)")
                    break
        except:
            pass
        
        return causes if causes else ["원인 분석 실패 - 응답 확인 필요"]

    def scan_endpoint(self, url, params, method="GET"):
        """특정 엔드포인트 XSS 스캔"""
        print(f"\n[XSS SCAN] Endpoint → {url} ({method})")
        print(f"[INFO] Parameters: {params}")

        xss_payloads = XSS_QUICK_PAYLOADS if self.quick_mode else XSS_PAYLOADS

        for param in params:
            if (url, param) in self.vulnerable_params:
                print(f"[SKIP] {param} - 이미 취약점 발견됨")
                continue
            
            # POST 엔드포인트 확인
            is_post_endpoint = any(keyword in url.lower() for keyword in ['/preview', '/create', '/update', '/post'])
            use_post = (method == "POST") or is_post_endpoint
            
            for payload in xss_payloads:
                if use_post:
                    response = self.http_client.post_with_payload(url, param, payload)
                else:
                    response = self.http_client.get_with_payload(url, param, payload)

                if response and response.get("body"):
                    result = self.xss_detector.detect(
                        payload, 
                        response["body"], 
                        url,
                        response.get("status")
                    )
                    if result:
                        # False Positive 제거
                        if result.get("executable") is False and result.get("severity") == "Low":
                            continue
                        
                        causes = self.analyze_vulnerability_cause(payload, response["body"], param, result)
                        
                        # 응답 컨텍스트 추출
                        body_snippet = response["body"]
                        payload_pos = body_snippet.find(payload)
                        if payload_pos == -1:
                            import urllib.parse
                            encoded = urllib.parse.quote(payload)
                            payload_pos = body_snippet.find(encoded)
                        
                        context = ""
                        if payload_pos != -1:
                            start = max(0, payload_pos - 50)
                            end = min(len(body_snippet), payload_pos + len(payload) + 50)
                            context = body_snippet[start:end].replace("\n", " ").replace("\r", "")
                        
                        vuln = {
                            "type": "XSS",
                            "endpoint": url,
                            "param": param,
                            "payload": payload,
                            "severity": result.get("severity", "HIGH"),
                            "causes": causes,
                            "response_context": context[:200] if context else "컨텍스트 없음",
                            "executable": result.get("executable", False)
                        }
                        self.vulnerabilities.append(vuln)
                        self.vulnerable_params.add((url, param))
                        print(f"[!] XSS 취약점 발견: {param} = {payload[:30]}...")
                        print(f"    원인: {', '.join(causes)}")
                        break

    def scan(self, endpoints):
        """엔드포인트 리스트 XSS 스캔"""
        start_time = time.time()

        print("=" * 60)
        print("XSS (Cross-Site Scripting) 스캔 시작")
        if self.quick_mode:
            print("[INFO] 빠른 모드 활성화 - 핵심 페이로드만 테스트")
        print("=" * 60)

        for ep in endpoints:
            url = ep["url"]
            params = ep["params"]
            method = ep.get("method", "GET")
            self.scan_endpoint(url, params, method)

        elapsed = time.time() - start_time
        print(f"\n{'='*60}")
        print(f"XSS 스캔 완료 (소요 시간: {elapsed:.2f}초)")
        print(f"[INFO] 총 {len(self.vulnerabilities)}개의 XSS 취약점 발견")
        print("=" * 60)
        
        return self.vulnerabilities




