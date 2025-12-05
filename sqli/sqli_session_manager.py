# sqli/sqli_session_manager.py

import requests
import time


class SessionManager:
    """
    로그인 → 세션 쿠키 추출 → 세션 유지 (SQL Injection 스캐너용)
    """

    def __init__(self, login_url=None, username=None, password=None):
        self.login_url = login_url
        self.username = username
        self.password = password

        self.session = requests.Session()
        self.logged_in = False
        self.last_login_time = None

    def login(self):
        """로그인 요청 후 세션 쿠키 저장"""
        if not self.login_url:
            print("[INFO] 로그인 URL이 설정되지 않아 로그인 없이 진행합니다.")
            return

        print(f"[INFO] 로그인 시도 중: {self.login_url}")

        payload = {
            "username": self.username,
            "password": self.password
        }

        try:
            response = self.session.post(self.login_url, json=payload)

            # Flask 세션은 응답 본문으로 성공 여부 확인
            if response.status_code == 200:
                try:
                    data = response.json()
                    if data.get('success') or 'user' in data:
                        print("[SUCCESS] 로그인 성공, 세션 쿠키 저장됨.")
                        self.logged_in = True
                        self.last_login_time = time.time()
                        return
                except:
                    pass
            
            # 쿠키가 있으면 성공으로 간주 (Flask 세션)
            if len(self.session.cookies) > 0:
                print("[SUCCESS] 로그인 성공 (쿠키 확인), 세션 쿠키 저장됨.")
                self.logged_in = True
                self.last_login_time = time.time()
                return

            print(f"[ERROR] 로그인 실패 (status={response.status_code})")
            if response.status_code == 401:
                print("[INFO] 사용자명 또는 비밀번호가 올바르지 않습니다.")

        except Exception as e:
            print(f"[ERROR] 로그인 요청 중 오류 발생: {e}")

    def ensure_session(self):
        """
        세션이 없거나 오래되면 재로그인
        """
        if not self.logged_in:
            self.login()
            return

        # last_login_time이 None이면 현재 시간으로 설정
        if self.last_login_time is None:
            self.last_login_time = time.time()
            return

        # 30분 지나면 재로그인 (사이트마다 다름)
        if time.time() - self.last_login_time > (30 * 60):
            print("[INFO] 세션 만료, 재로그인 중…")
            self.login()

    def get_session(self):
        """
        스캐너가 HTTP 요청을 보낼 때 사용하는 session 객체 반환
        """
        self.ensure_session()
        return self.session

