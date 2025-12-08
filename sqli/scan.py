#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SQL Injection 자동화 스캔 스크립트
- 타겟 URL 지정 가능
- 엔드포인트 자동 수집
- 이전 스캔 결과 재사용
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqli.sqli_scanner import SQLiScanner
from sqli.sqli_endpoint_discovery import EndpointDiscovery
from sqli.sqli_session_manager import SessionManager
from report.json_reporter import JSONReporter
from report.html_reporter import HTMLReporter
import time
import argparse
import json
from urllib.parse import urlparse, urlunparse


def load_previous_endpoints(target_url, report_path="reports/report.json"):
    """이전 스캔 결과에서 엔드포인트 재사용"""
    endpoints = []
    
    if not os.path.exists(report_path):
        return endpoints
    
    try:
        with open(report_path, 'r', encoding='utf-8') as f:
            prev_data = json.load(f)
            if not isinstance(prev_data, list) or len(prev_data) == 0:
                return endpoints
            
            seen = set()
            target_parsed = urlparse(target_url)
            
            for vuln in prev_data:
                if vuln.get('type') != 'SQL Injection':
                    continue
                    
                ep_url = vuln.get('endpoint', '')
                if ep_url:
                    ep_parsed = urlparse(ep_url)
                    if ep_parsed.hostname == target_parsed.hostname:
                        new_ep = urlunparse((
                            target_parsed.scheme,
                            target_parsed.netloc,
                            ep_parsed.path,
                            ep_parsed.params,
                            ep_parsed.query,
                            ep_parsed.fragment
                        ))
                        if new_ep not in seen:
                            seen.add(new_ep)
                            endpoints.append({
                                "url": new_ep,
                                "params": [vuln.get('param', 'id')],
                                "method": "GET"
                            })
            
            if endpoints:
                print(f"[INFO] 이전 스캔 결과에서 {len(endpoints)}개 SQL Injection 엔드포인트 재사용")
    except Exception as e:
        print(f"[WARN] 이전 보고서 읽기 실패: {e}")
    
    return endpoints


def discover_endpoints(target_url, max_endpoints=50):
    """엔드포인트 자동 탐지"""
    print(f"\n[DISCOVERY] {target_url} 엔드포인트 자동 탐지 중...")
    
    endpoints = []
    
    # 1. 이전 스캔 결과에서 재사용
    prev_endpoints = load_previous_endpoints(target_url)
    endpoints.extend(prev_endpoints)
    
    # 2. 기본 SQL Injection 취약 엔드포인트 (seProject 기반)
    default_endpoints = [
        # Student 엔드포인트
        {"url": target_url + "/api/students/search", "params": ["name"], "method": "GET"},  # SQL Injection 취약점 확인됨
        {"url": target_url + "/api/students", "params": ["id", "name", "phone", "email", "subject"], "method": "GET"},
        
        # Board 엔드포인트
        {"url": target_url + "/api/board", "params": ["search", "page", "per_page"], "method": "GET"},
        {"url": target_url + "/api/board/logs", "params": ["file"], "method": "GET"},  # File Inclusion 취약점
        {"url": target_url + "/api/board/include", "params": ["file"], "method": "GET"},  # LFI 취약점
        {"url": target_url + "/api/board/attachments", "params": ["path"], "method": "GET"},  # File Inclusion 취약점
        {"url": target_url + "/api/board/preview", "params": ["content"], "method": "POST"},  # XSS 취약점
        
        # Schedule 엔드포인트
        {"url": target_url + "/api/schedule", "params": ["class_id", "student_id", "schedule_date"], "method": "GET"},
        
        # Progress 엔드포인트
        {"url": target_url + "/api/progress", "params": ["student_id", "class_id", "schedule_id", "past_schedules"], "method": "GET"},
        
        # Attendance 엔드포인트
        {"url": target_url + "/api/attendance", "params": ["class_id", "attendance_date"], "method": "GET"},
        {"url": target_url + "/api/attendance/students", "params": ["class_id", "schedule_date"], "method": "GET"},
        {"url": target_url + "/api/attendance/students-by-date", "params": ["schedule_date"], "method": "GET"},
        {"url": target_url + "/api/attendance/student", "params": ["student_id"], "method": "GET"},
        
        # Homework 엔드포인트
        {"url": target_url + "/api/homework", "params": ["student_id", "progress_id"], "method": "GET"},
        
        # Payment 엔드포인트
        {"url": target_url + "/api/payments", "params": ["student_id"], "method": "GET"},
        
        # Class 엔드포인트
        {"url": target_url + "/api/classes", "params": ["id", "name"], "method": "GET"},
        
        # User/Auth 엔드포인트
        {"url": target_url + "/api/auth/register", "params": ["username", "email", "password", "name"], "method": "POST"},
        {"url": target_url + "/api/auth/login", "params": ["username", "password"], "method": "POST"},
        
        # 일반 검색 엔드포인트
        {"url": target_url + "/search", "params": ["q", "query", "keyword", "search"], "method": "GET"},
        {"url": target_url + "/api/search", "params": ["q", "query", "keyword"], "method": "GET"},
    ]
    
    seen_urls = {ep["url"] for ep in endpoints}
    for ep in default_endpoints:
        if ep["url"] not in seen_urls:
            endpoints.append(ep)
            seen_urls.add(ep["url"])
    
    # 3. 자동 탐지
    try:
        discovery = EndpointDiscovery(target_url)
        discovery.timeout = 3
        discovered = discovery.discover()
        
        if discovered:
            for discovered_ep in discovered:
                if len(endpoints) >= max_endpoints:
                    break
                if discovered_ep["url"] not in seen_urls:
                    endpoints.append({
                        "url": discovered_ep["url"],
                        "params": discovered_ep.get("params", ["id", "q", "search"]),
                        "method": "GET"
                    })
                    seen_urls.add(discovered_ep["url"])
            
            print(f"[INFO] 자동 탐지로 추가 엔드포인트 발견")
    except Exception as e:
        print(f"[WARN] 엔드포인트 자동 탐지 실패: {e}")
    
    return endpoints


def setup_session(session_cookie=None, no_session=False, target_url="http://192.168.100.85:8080", username="ehdgk", password="ehdgk"):
    """세션 설정 - 자동 로그인 지원"""
    if no_session:
        return None
    session_manager = SessionManager()
    
    if session_cookie:
        # 수동으로 세션 쿠키 지정
        session_manager.session.cookies.set('session', session_cookie, path='/')
        session_manager.logged_in = True
        session_manager.last_login_time = time.time()
        print("[SUCCESS] 세션 쿠키 설정 완료")
    elif target_url:
        # 자동 로그인 시도
        # 일반적인 로그인 엔드포인트 목록
        login_urls = [
            target_url + "/api/auth/login",
            target_url + "/api/login",
            target_url + "/login",
            target_url + "/auth/login"
        ]
        
        login_success = False
        for login_url in login_urls:
            try:
                session_manager.login_url = login_url
                session_manager.username = username
                session_manager.password = password
                session_manager.login()
                
                if session_manager.logged_in:
                    login_success = True
                    print(f"[SUCCESS] 자동 로그인 성공: {login_url}")
                    # 세션 쿠키 추출
                    session_cookie_value = session_manager.session.cookies.get('session', '')
                    if session_cookie_value:
                        print(f"[INFO] 세션 쿠키 자동 추출 완료")
                    break
            except Exception as e:
                continue
    
    return session_manager


def main():
    parser = argparse.ArgumentParser(description="SQL Injection 자동화 스캔 스크립트")
    parser.add_argument("--url", type=str, required=True, help="타겟 URL (필수)")
    parser.add_argument("--endpoints", type=str, nargs="+", help="수동으로 지정할 엔드포인트 (선택)")
    parser.add_argument("--params", type=str, nargs="+", help="수동으로 지정할 파라미터 (선택)")
    parser.add_argument("--session", type=str, help="세션 쿠키 (선택)")
    parser.add_argument("--no-session", action="store_true", help="세션 쿠키 사용 안 함")
    parser.add_argument("--quick", action="store_true", default=True, help="빠른 모드 (기본값: True)")
    parser.add_argument("--full", action="store_true", help="전체 페이로드 모드")
    parser.add_argument("--max-endpoints", type=int, default=50, help="최대 엔드포인트 수 (기본값: 20)")
    args = parser.parse_args()
    
    target_url = args.url.rstrip('/')
    
    print("=" * 70)
    print("SQL Injection 자동화 스캔")
    print(f"타겟: {target_url}")
    print("=" * 70)
    
    # 세션 설정
    session_manager = setup_session(args.session if args.session else None, args.no_session)
    
    # 엔드포인트 구성
    endpoints = []
    
    if args.endpoints and args.params:
        # 수동 지정
        for ep, param_str in zip(args.endpoints, args.params):
            url = target_url + ep if not ep.startswith('http') else ep
            params = param_str.split(',')
            endpoints.append({
                "url": url,
                "params": params,
                "method": "GET"
            })
        print(f"[INFO] 수동 지정된 엔드포인트: {len(endpoints)}개")
    else:
        # 자동 수집
        endpoints = discover_endpoints(target_url, max_endpoints=args.max_endpoints)
    
    if not endpoints:
        print("[ERROR] 스캔할 엔드포인트가 없습니다.")
        return
    
    print(f"\n[INFO] 총 {len(endpoints)}개 엔드포인트 스캔 예정:")
    for i, ep in enumerate(endpoints[:10], 1):
        print(f"  [{i}] {ep['url']} (파라미터: {', '.join(ep['params'])})")
    if len(endpoints) > 10:
        print(f"  ... 외 {len(endpoints) - 10}개")
    
    # SQL Injection 스캔 실행
    quick_mode = not args.full
    print(f"\n[SCAN] SQL Injection 스캔 시작 (모드: {'빠른' if quick_mode else '전체'})...")
    
    scanner = SQLiScanner(session_manager=session_manager, quick_mode=quick_mode)
    vulnerabilities = scanner.scan(endpoints)
    
    # 결과 출력
    print("\n" + "=" * 70)
    print("스캔 결과")
    print("=" * 70)
    
    if vulnerabilities:
        print(f"\n[!] {len(vulnerabilities)}개의 SQL Injection 취약점 발견!")
        for i, vuln in enumerate(vulnerabilities[:10], 1):
            print(f"\n  [{i}] {vuln['type']} - {vuln['severity']}")
            print(f"      엔드포인트: {vuln['endpoint']}")
            print(f"      파라미터: {vuln['param']}")
            print(f"      페이로드: {vuln['payload'][:50]}...")
            if 'causes' in vuln:
                print(f"      원인:")
                for cause in vuln['causes']:
                    print(f"        - {cause}")
    else:
        print("\n[INFO] 발견된 SQL Injection 취약점이 없습니다.")
    
    # 보고서 생성
    print("\n[REPORT] 보고서 생성 중...")
    json_file = JSONReporter().generate(vulnerabilities, scan_type="sqli")
    html_file = HTMLReporter().generate(vulnerabilities, scan_type="sqli")
    print(f"[INFO] 보고서 생성 완료: {os.path.basename(json_file)}, {os.path.basename(html_file)}")
    
    print("\n" + "=" * 70)


if __name__ == "__main__":
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    main()

