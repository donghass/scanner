# xss/xss_endpoint_discovery.py

import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
import re

class EndpointDiscovery:
    """
    웹 서비스의 엔드포인트와 파라미터를 자동으로 탐지 (XSS용)
    """
    
    def __init__(self, base_url, timeout=3):
        self.base_url = base_url.rstrip('/')
        self.timeout = timeout
        self.discovered_endpoints = []
        # XSS 취약 엔드포인트 우선 탐지
        self.common_paths = [
            '/', '/api', '/board', '/preview', '/create', '/update',
            '/api/board', '/api/board/preview', '/api/board/create',
            '/board/preview', '/board/create'
        ]
        
    def discover_from_html(self, html_content, base_url):
        """HTML에서 링크와 폼을 추출하여 엔드포인트 발견"""
        soup = BeautifulSoup(html_content, 'html.parser')
        endpoints = set()
        params = set()
        
        # 링크에서 엔드포인트 추출
        for link in soup.find_all('a', href=True):
            href = link['href']
            if href.startswith('/') or href.startswith('http'):
                full_url = urljoin(base_url, href)
                if full_url.startswith(base_url):
                    endpoints.add(full_url)
        
        # 폼에서 엔드포인트와 파라미터 추출
        for form in soup.find_all('form'):
            action = form.get('action', '')
            if action:
                full_url = urljoin(base_url, action)
                if full_url.startswith(base_url):
                    endpoints.add(full_url)
            
            # 폼의 input 필드에서 파라미터 이름 추출
            for input_tag in form.find_all('input'):
                name = input_tag.get('name')
                if name:
                    params.add(name)
        
        # GET 파라미터 추출
        for link in soup.find_all('a', href=True):
            href = link['href']
            if '?' in href:
                query_string = href.split('?')[1].split('#')[0]
                for param in query_string.split('&'):
                    if '=' in param:
                        params.add(param.split('=')[0])
        
        return list(endpoints), list(params)
    
    def discover_from_response(self, url):
        """특정 URL의 응답에서 엔드포인트 발견"""
        try:
            response = requests.get(url, timeout=self.timeout, verify=False)
            if response.status_code == 200:
                endpoints, params = self.discover_from_html(response.text, self.base_url)
                return {
                    'url': url,
                    'status': response.status_code,
                    'endpoints': endpoints,
                    'params': params
                }
        except Exception as e:
            print(f"[WARN] {url} 탐지 실패: {e}")
        return None
    
    def discover(self):
        """메인 탐지 함수"""
        print(f"[DISCOVERY] {self.base_url} 엔드포인트 탐지 시작...")
        
        # 루트 페이지에서 먼저 엔드포인트 발견
        root_result = self.discover_from_response(self.base_url)
        if root_result:
            print(f"[FOUND] 루트 페이지에서 엔드포인트 발견")
            # 루트 페이지 자체도 엔드포인트로 추가
            root_params = root_result.get('params', [])
            if not root_params:
                root_params = ['content', 'title', 'q', 'search', 'keyword', 'name']
            self.discovered_endpoints.append({
                'url': self.base_url,
                'status': root_result['status'],
                'endpoints': root_result['endpoints'],
                'params': root_params
            })
            
            # 루트에서 발견된 엔드포인트들도 테스트
            for endpoint_url in root_result['endpoints']:
                if endpoint_url not in [ep['url'] for ep in self.discovered_endpoints]:
                    ep_result = self.discover_from_response(endpoint_url)
                    if ep_result:
                        self.discovered_endpoints.append(ep_result)
        
        # 기본 경로들 테스트
        for path in self.common_paths:
            url = self.base_url + path
            # 이미 발견된 엔드포인트는 스킵
            if url in [ep['url'] for ep in self.discovered_endpoints]:
                continue
            result = self.discover_from_response(url)
            if result:
                self.discovered_endpoints.append(result)
                print(f"[FOUND] {url} (Status: {result['status']})")
        
        # 발견된 엔드포인트 정리
        structured = []
        seen_urls = set()
        
        for ep in self.discovered_endpoints:
            url = ep['url']
            if url not in seen_urls:
                seen_urls.add(url)
                # 파라미터가 없으면 XSS에 적합한 파라미터 이름 사용
                params = ep.get('params', [])
                if not params:
                    params = ['content', 'title', 'q', 'search', 'keyword', 'name']
                
                structured.append({
                    'url': url,
                    'params': params[:5]  # 최대 5개 파라미터만
                })
        
        print(f"[DISCOVERY] 총 {len(structured)}개 엔드포인트 발견")
        return structured

