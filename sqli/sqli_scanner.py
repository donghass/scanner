# sqli/sqli_scanner.py

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqli.sqli_http_client import HTTPClient
from sqli.sqli_detector import SQLiDetector
from sqli.sqli_payloads import SQLiPayloads
import time
import json


class SQLiScanner:
    """
    SQL Injection 전용 스캐너
    - SQL Injection 취약점만 탐지
    - Boolean-based, Error-based 탐지 지원
    - 독립적으로 실행 가능
    """

    def __init__(self, session_manager=None, quick_mode=True):
        self.http_client = HTTPClient(session_manager=session_manager)
        self.sqli_detector = SQLiDetector()
        self.quick_mode = quick_mode
        self.vulnerabilities = []
        self.vulnerable_params = set()

    def scan_endpoint(self, url, params, method="GET"):
        """특정 엔드포인트 SQL Injection 스캔"""
        print(f"\n[SQLi SCAN] Endpoint → {url} ({method})")
        print(f"[INFO] Parameters: {params}")

        sqli_payloads_obj = SQLiPayloads()
        sqli_payloads = sqli_payloads_obj.get_all()[:10] if self.quick_mode else sqli_payloads_obj.get_all()
        boolean_pairs = sqli_payloads_obj.get_boolean_pairs()

        for param in params:
            if (url, param) in self.vulnerable_params:
                print(f"[SKIP] {param} - 이미 취약점 발견됨")
                continue
            
            # Boolean-based SQL Injection 테스트 (우선)
            for payload_true, payload_false in boolean_pairs:
                normal_response = self.http_client.get_with_payload(url, param, "")
                true_response = self.http_client.get_with_payload(url, param, payload_true)
                false_response = self.http_client.get_with_payload(url, param, payload_false)
                
                if normal_response and true_response and false_response:
                    normal_body = normal_response.get("body", "")
                    true_body = true_response.get("body", "")
                    false_body = false_response.get("body", "")
                    
                    normal_len = len(normal_body)
                    true_len = len(true_body)
                    false_len = len(false_body)
                    
                    try:
                        normal_data = json.loads(normal_body) if normal_body else {}
                        true_data = json.loads(true_body) if true_body else {}
                        false_data = json.loads(false_body) if false_body else {}
                        
                        # 다양한 JSON 구조 지원 (students, data, results 등)
                        normal_count = 0
                        true_count = 0
                        false_count = 0
                        
                        for key in ['students', 'data', 'results', 'items', 'users', 'products']:
                            if isinstance(normal_data.get(key), list):
                                normal_count = len(normal_data.get(key))
                            if isinstance(true_data.get(key), list):
                                true_count = len(true_data.get(key))
                            if isinstance(false_data.get(key), list):
                                false_count = len(false_data.get(key))
                        
                        is_vulnerable = False
                        causes = []
                        
                        if true_count > normal_count and true_count > false_count:
                            is_vulnerable = True
                            causes.append(f"Boolean-based SQL Injection: 1=1에서 {true_count}개 결과, 정상에서 {normal_count}개 결과")
                        elif true_len > normal_len * 1.5:
                            is_vulnerable = True
                            causes.append(f"응답 길이 차이: 1=1={true_len} bytes, 정상={normal_len} bytes")
                        elif true_body != false_body and true_len != false_len:
                            is_vulnerable = True
                            causes.append(f"1=1과 1=2의 응답이 다름 (길이: {true_len} vs {false_len})")
                        
                        if is_vulnerable:
                            causes.append("조건부 SQL 쿼리 조작 가능")
                            vuln = {
                                "type": "SQL Injection",
                                "endpoint": url,
                                "param": param,
                                "payload": f"{payload_true} / {payload_false}",
                                "severity": "CRITICAL",
                                "causes": causes,
                                "response_context": f"True: {true_count}개/{true_len} bytes, Normal: {normal_count}개/{normal_len} bytes, False: {false_count}개/{false_len} bytes"
                            }
                            self.vulnerabilities.append(vuln)
                            self.vulnerable_params.add((url, param))
                            print(f"[!] SQLi 취약점 발견 (Boolean-based): {param} = {payload_true}")
                            print(f"    결과 수: True={true_count}, Normal={normal_count}, False={false_count}")
                            break
                    except (json.JSONDecodeError, AttributeError, KeyError):
                        # JSON이 아닌 경우 - 길이로만 판단
                        if true_len != false_len and true_len > normal_len * 1.2:
                            causes = [
                                f"Boolean-based SQL Injection 탐지됨 (응답 길이 차이)",
                                f"1=1 응답: {true_len} bytes, 정상: {normal_len} bytes, 1=2: {false_len} bytes",
                                "조건부 SQL 쿼리 조작 가능"
                            ]
                            vuln = {
                                "type": "SQL Injection",
                                "endpoint": url,
                                "param": param,
                                "payload": f"{payload_true} / {payload_false}",
                                "severity": "CRITICAL",
                                "causes": causes,
                                "response_context": f"True: {true_len} bytes, Normal: {normal_len} bytes, False: {false_len} bytes"
                            }
                            self.vulnerabilities.append(vuln)
                            self.vulnerable_params.add((url, param))
                            print(f"[!] SQLi 취약점 발견 (Boolean-based): {param} = {payload_true}")
                            print(f"    응답 길이 차이: {true_len} vs {normal_len} vs {false_len} bytes")
                            break
            
            # Error-based SQL Injection 테스트
            for payload in sqli_payloads:
                response = self.http_client.get_with_payload(url, param, payload)

                if response and response.get("body"):
                    result = self.sqli_detector.detect_error_based(payload, response["body"], url)
                    if result:
                        causes = ["SQL 에러 메시지 노출"]
                        vuln = {
                            "type": "SQL Injection",
                            "endpoint": url,
                            "param": param,
                            "payload": payload,
                            "severity": "CRITICAL",
                            "causes": causes,
                            "response_context": response["body"][:200]
                        }
                        self.vulnerabilities.append(vuln)
                        self.vulnerable_params.add((url, param))
                        print(f"[!] SQLi 취약점 발견 (Error-based): {param} = {payload[:30]}...")
                        break

    def scan(self, endpoints):
        """엔드포인트 리스트 SQL Injection 스캔"""
        start_time = time.time()

        print("=" * 60)
        print("SQL Injection 스캔 시작")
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
        print(f"SQL Injection 스캔 완료 (소요 시간: {elapsed:.2f}초)")
        print(f"[INFO] 총 {len(self.vulnerabilities)}개의 SQL Injection 취약점 발견")
        print("=" * 60)
        
        return self.vulnerabilities

