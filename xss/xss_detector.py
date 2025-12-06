# xss/xss_detector.py

from bs4 import BeautifulSoup
import json
import re

class XSSDetector:
    def __init__(self):
        self.results = []

    def is_json_response(self, response_text):
        """응답이 JSON인지 확인"""
        try:
            json.loads(response_text)
            return True
        except (json.JSONDecodeError, ValueError):
            return False

    def is_html_response(self, response_text):
        """응답이 HTML인지 확인"""
        # HTML 태그가 있는지 확인
        html_pattern = re.compile(r'<[a-z][\s\S]*>', re.IGNORECASE)
        return bool(html_pattern.search(response_text))

    def check_json_xss(self, payload, response_text):
        """JSON 응답에서 실제 실행 가능한 XSS인지 확인"""
        try:
            data = json.loads(response_text)
            
            # XSS에 취약한 필드명 (프론트엔드에서 innerHTML 등으로 사용될 가능성이 높은 필드)
            vulnerable_fields = ['content', 'title', 'preview', 'body', 'text', 'html', 'description', 'message', 'comment']
            
            # JSON 구조를 재귀적으로 탐색
            def find_payload_in_json(obj, path=""):
                if isinstance(obj, dict):
                    for key, value in obj.items():
                        current_path = f"{path}.{key}" if path else key
                        if isinstance(value, str):
                            # 문자열 값에 페이로드가 포함되어 있고, 이스케이프되지 않았는지 확인
                            if payload in value:
                                # 이스케이프된 버전과 비교
                                escaped = value.replace("<", "&lt;").replace(">", "&gt;")
                                if payload not in escaped:
                                    # 이스케이프되지 않은 원본이 있음
                                    # 취약한 필드명인 경우 우선순위 높음
                                    is_vulnerable_field = any(vf in key.lower() for vf in vulnerable_fields)
                                    return {
                                        "found": True,
                                        "path": current_path,
                                        "value": value,
                                        "is_escaped": False,
                                        "is_vulnerable_field": is_vulnerable_field
                                    }
                        else:
                            result = find_payload_in_json(value, current_path)
                            if result:
                                return result
                elif isinstance(obj, list):
                    for i, item in enumerate(obj):
                        result = find_payload_in_json(item, f"{path}[{i}]")
                        if result:
                            return result
                elif isinstance(obj, str):
                    if payload in obj:
                        escaped = obj.replace("<", "&lt;").replace(">", "&gt;")
                        if payload not in escaped:
                            return {
                                "found": True,
                                "path": path,
                                "value": obj,
                                "is_escaped": False,
                                "is_vulnerable_field": False
                            }
                return None
            
            result = find_payload_in_json(data)
            return result
        except:
            return None

    def is_escaped_in_html_source(self, payload, source_text):
        """원본 HTML 소스에서 페이로드가 HTML 엔티티로 이스케이프되었는지 확인"""
        # 다양한 HTML 엔티티 이스케이프 패턴 확인
        escaped_variants = []
        
        # 전체 페이로드를 한 번에 이스케이프 (모든 특수문자 포함)
        # 패턴 1: &lt; &gt; &quot; &#39;
        escaped1 = payload.replace("<", "&lt;").replace(">", "&gt;").replace("'", "&#39;").replace('"', "&quot;")
        escaped_variants.append(escaped1)
        
        # 패턴 2: &#60; &#62; &#39; &#34;
        escaped2 = payload.replace("<", "&#60;").replace(">", "&#62;").replace("'", "&#39;").replace('"', "&#34;")
        escaped_variants.append(escaped2)
        
        # 패턴 3: &#x3c; &#x3e; &#x27; &#x22;
        escaped3 = payload.replace("<", "&#x3c;").replace(">", "&#x3e;").replace("'", "&#x27;").replace('"', "&#x22;")
        escaped_variants.append(escaped3)
        
        # 패턴 4: &lt; &gt; &#x27; &quot; (혼합)
        escaped4 = payload.replace("<", "&lt;").replace(">", "&gt;").replace("'", "&#x27;").replace('"', "&quot;")
        escaped_variants.append(escaped4)
        
        # 패턴 5: &lt; &gt; &#39; &quot; (혼합)
        escaped5 = payload.replace("<", "&lt;").replace(">", "&gt;").replace("'", "&#39;").replace('"', "&quot;")
        escaped_variants.append(escaped5)
        
        # 패턴 6: &#X3C; &#X3E; (대문자)
        escaped6 = payload.replace("<", "&#X3C;").replace(">", "&#X3E;")
        if "'" in escaped6:
            escaped6 = escaped6.replace("'", "&#39;")
        if '"' in escaped6:
            escaped6 = escaped6.replace('"', "&quot;")
        escaped_variants.append(escaped6)
        
        # 원본 소스에 이스케이프된 버전이 있는지 확인
        for escaped in escaped_variants:
            if escaped in source_text:
                # 이스케이프된 버전이 있고, 원본 페이로드가 직접 나타나지 않으면 이스케이프됨
                if payload not in source_text:
                    return True
                # 둘 다 있는 경우, 이스케이프된 버전이 더 많거나 같으면 이스케이프됨
                if source_text.count(escaped) >= source_text.count(payload):
                    return True
        
        return False

    def check_html_xss(self, payload, response_text):
        """HTML 응답에서 실제 실행 가능한 XSS인지 확인"""
        soup = BeautifulSoup(response_text, "html.parser")
        
        # 원본 HTML 소스에서 이스케이프 여부 확인
        is_escaped = self.is_escaped_in_html_source(payload, response_text)
        
        # 1) <script> 태그 내부에 있는지 확인 (실행 가능)
        script_tags = soup.find_all("script")
        for tag in script_tags:
            if payload in str(tag.string or ""):
                # 이스케이프되어 있으면 False Positive
                if is_escaped:
                    return None
                return {
                    "type": "Stored XSS (script tag)",
                    "severity": "High",
                    "executable": True,
                    "context": "script_tag"
                }
        
        # 2) 이벤트 핸들러에 있는지 확인 (실행 가능)
        events = ["onerror", "onload", "onclick", "onmouseover", "onfocus", "onmouseenter"]
        for tag in soup.find_all():
            for event in events:
                if tag.has_attr(event):
                    attr_value = tag.get(event, "")
                    if payload in attr_value:
                        # 이스케이프되어 있으면 False Positive
                        if is_escaped:
                            return None
                        return {
                            "type": "Stored XSS (event handler)",
                            "severity": "High",
                            "executable": True,
                            "context": f"event_handler_{event}"
                        }
        
        # 3) HTML 속성에 있는지 확인 (일부 실행 가능)
        for tag in soup.find_all():
            for attr_name, attr_value in tag.attrs.items():
                if isinstance(attr_value, str) and payload in attr_value:
                    # 이스케이프되어 있으면 False Positive
                    if is_escaped:
                        return None
                    
                    # href, src 등에 javascript: 프로토콜이 있으면 실행 가능
                    if attr_name in ["href", "src", "action"] and "javascript:" in attr_value.lower():
                        return {
                            "type": "Reflected XSS (javascript: protocol)",
                            "severity": "High",
                            "executable": True,
                            "context": f"attribute_{attr_name}"
                        }
                    # 일반 속성에 있으면 부분 실행 가능 (속성 이스케이프 필요)
                    return {
                        "type": "Reflected XSS (HTML attribute)",
                        "severity": "Medium",
                        "executable": False,
                        "context": f"attribute_{attr_name}"
                    }
        
        # 4) HTML 본문에 있는지 확인 (컨텍스트에 따라 다름)
        if payload in response_text:
            # 이스케이프되어 있으면 False Positive
            if is_escaped:
                return None
            
            # 이스케이프되지 않았는지 확인
            if payload.replace("<", "&lt;") not in response_text:
                return {
                    "type": "Reflected XSS (HTML body)",
                    "severity": "Medium",
                    "executable": False,  # 컨텍스트에 따라 다름
                    "context": "html_body"
                }
        
        return None

    def detect(self, payload, response_text, url, response_status=None):
        finding = {}
        
        # 응답 타입 확인
        is_json = self.is_json_response(response_text)
        is_html = self.is_html_response(response_text)
        
        # JSON 응답 처리
        if is_json:
            # JSON 에러 메시지에 포함된 경우 (False Positive) - 먼저 확인
            error_keywords = [
                "SQL Error", "error", "errno", "exception", "traceback",
                "No such file", "file not found", "permission denied",
                "syntax error", "programming error", "database error"
            ]
            is_error_response = any(keyword.lower() in response_text.lower() for keyword in error_keywords)
            
            # 에러 응답이고 페이로드가 error 필드에만 있는 경우는 제외
            if is_error_response:
                try:
                    data = json.loads(response_text)
                    # error 필드에만 있고 다른 필드에는 없는 경우
                    if "error" in data and payload in str(data.get("error", "")):
                        # success: false인 에러 응답은 실제 XSS가 아님
                        if data.get("success") == False:
                            return None
                except:
                    pass
            
            json_result = self.check_json_xss(payload, response_text)
            if json_result and not json_result.get("is_escaped", True):
                # JSON 경로 확인 - error 필드가 아닌 경우만
                json_path = json_result.get("path", "")
                if "error" not in json_path.lower():
                    # 취약한 필드명인 경우 심각도 높음
                    is_vulnerable_field = json_result.get("is_vulnerable_field", False)
                    severity = "CRITICAL" if is_vulnerable_field else "High"
                    
                    # JSON에서 이스케이프되지 않은 페이로드 발견 (에러 필드가 아님)
                    finding = {
                        "type": "Reflected XSS (JSON)",
                        "severity": severity,
                        "url": url,
                        "payload": payload,
                        "json_path": json_path,
                        "executable": True,  # 프론트엔드에서 innerHTML 등으로 사용 시 실행 가능
                        "context": "json_response"
                    }
                    self.results.append(finding)
                    return finding
                else:
                    # error 필드에만 있는 것은 실제 XSS가 아님
                    return None
        
        # HTML 응답 처리
        if is_html:
            html_result = self.check_html_xss(payload, response_text)
            if html_result:
                finding = {
                    "type": html_result["type"],
                    "severity": html_result["severity"],
                    "url": url,
                    "payload": payload,
                    "executable": html_result["executable"],
                    "context": html_result["context"]
                }
                self.results.append(finding)
                return finding
        
        # JSON도 HTML도 아닌 경우 (텍스트 응답)
        # 단순 반영만으로는 XSS로 판단하지 않음
        # 하지만 특정 컨텍스트에서는 실행 가능할 수 있음
        if payload in response_text:
            # 이스케이프 확인
            escaped = response_text.replace("<", "&lt;").replace(">", "&gt;")
            if payload not in escaped:
                # 이스케이프되지 않았지만, 컨텍스트 불명확
                finding = {
                    "type": "Reflected XSS (Potential)",
                    "severity": "Low",
                    "url": url,
                    "payload": payload,
                    "executable": False,  # 컨텍스트 확인 필요
                    "context": "unknown"
                }
                self.results.append(finding)
                return finding
        
        return None

