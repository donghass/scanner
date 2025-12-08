# sqli/sqli_session_manager.py

import requests
import time


class SessionManager:
    def __init__(self, login_url=None, username=None, password=None):
        self.login_url = login_url
        self.username = username
        self.password = password

        self.session = requests.Session()
        self.logged_in = False
        self.last_login_time = None
        self.login_attempts = 0
        self.max_login_attempts = 3
        self.login_failed_permanently = False  # 영구 실패 플래그 추가

    def login(self):
        """로그인 요청 후 세션 쿠키 저장"""
        if not self.login_url:
            return  # 경고 메시지 제거 (무한루프 방지)
        
        # 영구 실패 플래그가 설정되어 있으면 더 이상 시도하지 않음
        if self.login_failed_permanently:
            return

        # 최대 시도 횟수 초과 시 영구 실패로 표시
        if self.login_attempts >= self.max_login_attempts:
            if not self.login_failed_permanently:
                print("[WARN] 로그인 시도 횟수 초과, 더 이상 시도하지 않습니다.")
                self.login_failed_permanently = True
                self.login_url = None  # login_url을 None으로 설정하여 무한루프 방지
            return

        self.login_attempts += 1
        print(f"[INFO] 로그인 시도 중: {self.login_url} (시도 {self.login_attempts}/{self.max_login_attempts})")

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
                        self.login_attempts = 0
                        self.login_failed_permanently = False  # 성공 시 플래그 리셋
                        return
                except:
                    pass
            
            # 쿠키가 있으면 성공으로 간주 (Flask 세션)
            if len(self.session.cookies) > 0:
                print("[SUCCESS] 로그인 성공 (쿠키 확인), 세션 쿠키 저장됨.")
                self.logged_in = True
                self.last_login_time = time.time()
                self.login_attempts = 0
                self.login_failed_permanently = False  # 성공 시 플래그 리셋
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
        # 영구 실패 플래그가 설정되어 있으면 더 이상 시도하지 않음
        if self.login_failed_permanently:
            return
        
        # 최대 시도 횟수 초과 시 더 이상 시도하지 않음
        if self.login_attempts >= self.max_login_attempts:
            return
        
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



