# xss/xss_http_client.py

import time
import requests


class HTTPClient:
    """
    XSS 스캐너의 HTTP 요청을 담당
    - payload 주입
    - 응답 시간 측정
    - 자동 재시도
    - 세션 기반 요청
    """

    def __init__(self, session_manager=None, timeout=5, retries=2):
        self.session_manager = session_manager
        self.timeout = timeout
        self.retries = retries

    def send_request(self, method, url, params=None, data=None, json_data=None, headers=None):
        """
        공통 HTTP 요청 처리
        응답 시간과 응답 본문을 반환함
        """
        session = (
            self.session_manager.get_session()
            if self.session_manager
            else requests.Session()
        )

        # headers 기본값 설정
        if headers is None:
            headers = {}
        
        # JSON 데이터인 경우 Content-Type 설정
        if json_data is not None and 'Content-Type' not in headers:
            headers['Content-Type'] = 'application/json'

        for attempt in range(self.retries + 1):
            start = time.time()
            try:
                response = session.request(
                    method=method.upper(),
                    url=url,
                    params=params,
                    data=data,
                    json=json_data,  # JSON 데이터 전송
                    headers=headers,
                    timeout=self.timeout
                )
                elapsed = time.time() - start

                return {
                    "status": response.status_code,
                    "body": response.text,
                    "headers": response.headers,
                    "time": elapsed
                }

            except requests.exceptions.Timeout:
                print(f"[WARN] 요청 타임아웃 발생 (재시도 중… {attempt+1}/{self.retries})")
                if attempt == self.retries:
                    return {"status": None, "body": "", "time": None}

            except Exception as e:
                print(f"[ERROR] 요청 중 오류 발생: {e}")
                return {"status": None, "body": "", "time": None}

    # GET 요청 + 페이로드 주입
    def get_with_payload(self, url, param_name, payload):
        params = {param_name: payload}
        return self.send_request("GET", url, params=params)

    # POST 요청 + 페이로드 주입 (JSON body로 전송)
    def post_with_payload(self, url, param_name, payload):
        json_data = {param_name: payload}
        return self.send_request("POST", url, json_data=json_data)


