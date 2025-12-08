# sqli/sqli_detector.py

import time

class SQLiDetector:
    SQL_ERROR_KEYWORDS = [
        "you have an error in your sql syntax",
        "warning: mysql",
        "unclosed quotation mark",
        "quoted string",
        "ORA-00933",
        "PG::SyntaxError",
        "syntax error at or near"
    ]

    def __init__(self):
        self.results = []

    def detect_error_based(self, payload, response_text, url):
        """에러 메시지 기반 SQLi"""
        for keyword in self.SQL_ERROR_KEYWORDS:
            if keyword.lower() in response_text.lower():
                result = {
                    "type": "SQL Injection (Error-Based)",
                    "severity": "High",
                    "url": url,
                    "payload": payload
                }
                self.results.append(result)
                return result
        return None

    def detect_boolean_based(self, payload_true, payload_false, resp_true, resp_false, url):
        """참/거짓 기반 반응 비교"""
        if resp_true.text != resp_false.text:
            result = {
                "type": "SQL Injection (Boolean-Based)",
                "severity": "High",
                "url": url,
                "payload_true": payload_true,
                "payload_false": payload_false,
            }
            self.results.append(result)
            return result
        return None

    def detect_time_based(self, start_time, end_time, threshold, payload, url):
        """시간 지연 기반 Blind SQLi"""
        if (end_time - start_time) >= threshold:
            result = {
                "type": "SQL Injection (Time-Based)",
                "severity": "High",
                "url": url,
                "payload": payload,
                "delay": end_time - start_time
            }
            self.results.append(result)
            return result
        return None



