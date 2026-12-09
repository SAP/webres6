#!/usr/bin/env python3
#
# SPDX-FileCopyrightText: 2026 SAP SE and IPv6 Web Resource Checker contributors
#
# SPDX-License-Identifier: Apache-2.0
#

"""
Unit tests for webres6_api.py

These tests cover the main API endpoints and functionality.
They use mocks for external services (Selenium, DNSProbe) to allow
testing in isolation.
"""

import unittest
import json
import os
import sys
from unittest.mock import patch
from datetime import datetime, timezone, timedelta
from ipaddress import ip_address

# Add parent directory to path to import the API module
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Mock environment variables before importing the API
test_env = {
    'SELENIUM_REMOTE_URL': 'http://localhost:4444/wd/hub',
    'DNSPROBE_API_URL': 'https://webres6.dev.sap/',
    'VALKEY_URL': '',
    'ENABLE_WHOIS': 'false',
    'ENABLE_SCOREBOARD': 'false',
}

for key, value in test_env.items():
    os.environ[key] = value

# Import the API module
import webres6_api

from webres6_api import create_webres6_app, check_component_health, gen_report_id, gen_json, get_ipv6_only_score, get_ipv6_score


class TestWebres6APIEndpoints(unittest.TestCase):
    """Test API endpoints"""

    @classmethod
    def setUpClass(cls):
        """Set up Flask test client"""
        cls.app = create_webres6_app()
        cls.client = cls.app.test_client()
        cls.app.config['TESTING'] = True

    def test_ping_endpoint(self):
        """Test /ping endpoint returns OK"""
        response = self.client.get('/ping')
        self.assertEqual(response.status_code, 200)
        data = json.loads(response.data)
        self.assertEqual(data['status'], 'ok')
        self.assertIn('ts', data)

    def test_res6_ping_endpoint(self):
        """Test /res6/ping endpoint returns OK"""
        response = self.client.get('/res6/ping')
        self.assertEqual(response.status_code, 200)
        data = json.loads(response.data)
        self.assertEqual(data['status'], 'ok')
        self.assertIn('ts', data)

    @patch('webres6_api.check_component_health')
    def test_healthz_endpoint_healthy(self, mock_health):
        """Test /healthz endpoint when all services are healthy"""
        mock_health.return_value = ({
            'ts': datetime.now(timezone.utc),
            'storage': 'ok',
            'dnsprobe': 'ok',
            'selenium': 'ok',
        }, True)

        response = self.client.get('/healthz')
        self.assertEqual(response.status_code, 200)
        data = json.loads(response.data)
        self.assertEqual(data['status'], 'ok')
        self.assertEqual(data['storage'], 'ok')
        self.assertEqual(data['dnsprobe'], 'ok')
        self.assertEqual(data['selenium'], 'ok')

    @patch('webres6_api.check_component_health')
    def test_healthz_endpoint_degraded(self, mock_health):
        """Test /healthz endpoint when a service is down"""
        mock_health.return_value = ({
            'ts': datetime.now(timezone.utc),
            'storage': 'ok',
            'dnsprobe': 'error: connection refused',
            'selenium': 'ok',
        }, False)

        response = self.client.get('/healthz')
        self.assertEqual(response.status_code, 503)
        data = json.loads(response.data)
        self.assertEqual(data['status'], 'degraded')
        self.assertIn('error', data['dnsprobe'])

    def test_serverconfig_endpoint(self):
        """Test /res6/serverconfig endpoint"""
        response = self.client.get('/res6/serverconfig')
        self.assertEqual(response.status_code, 200)
        data = json.loads(response.data)

        # Check required fields
        self.assertIn('version', data)
        self.assertIn('extensions', data)
        self.assertIn('screenshot_modes', data)
        self.assertIn('whois', data)
        self.assertIn('archive', data)
        self.assertIn('scoreboard', data)
        self.assertIn('max_wait', data)

        # Check types
        self.assertIsInstance(data['extensions'], list)
        self.assertIsInstance(data['screenshot_modes'], list)
        self.assertIsInstance(data['whois'], bool)
        self.assertIsInstance(data['archive'], bool)

        # Check cache control header
        self.assertIn('Cache-Control', response.headers)
        self.assertIn('max-age=900', response.headers['Cache-Control'])

    def test_metadata_endpoint(self):
        """Test /res6/$metadata endpoint"""
        response = self.client.get('/res6/$metadata')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content_type, 'application/xml; charset=utf-8')

    def test_url_endpoint_missing_parameter(self):
        """Test /res6/url endpoint with missing URL"""
        response = self.client.get('/res6/url()')
        self.assertEqual(response.status_code, 404)

    def test_url_endpoint_invalid_url(self):
        """Test /res6/url endpoint with invalid URL"""
        # Test with URL that has malformed netloc
        response = self.client.get('/res6/url(://invalid)')
        self.assertEqual(response.status_code, 400)
        data = json.loads(response.data)
        self.assertIn('error', data)

    def test_url_endpoint_invalid_scheme(self):
        """Test /res6/url endpoint with invalid scheme"""
        response = self.client.get('/res6/url(ftp://example.com)')
        self.assertEqual(response.status_code, 400)
        data = json.loads(response.data)
        self.assertIn('error', data)
        self.assertIn('scheme', data['error'].lower())

    def test_url_endpoint_url_too_long(self):
        """Test /res6/url endpoint with URL that is too long"""
        long_url = 'https://example.com/' + 'a' * 3000
        response = self.client.get(f'/res6/url({long_url})')
        self.assertEqual(response.status_code, 400)
        data = json.loads(response.data)
        self.assertIn('error', data)
        self.assertIn('too long', data['error'].lower())

    def test_url_endpoint_invalid_port(self):
        """Test /res6/url endpoint with invalid port"""
        response = self.client.get('/res6/url(https://example.com:99999)')
        self.assertEqual(response.status_code, 400)
        data = json.loads(response.data)
        self.assertIn('error', data)
        self.assertIn('port', data['error'].lower())

    def test_url_endpoint_hostname_with_spaces(self):
        """Test /res6/url endpoint with hostname containing spaces"""
        response = self.client.get('/res6/url(https://example .com)')
        self.assertEqual(response.status_code, 400)
        data = json.loads(response.data)
        self.assertIn('error', data)
        self.assertIn('invalid characters', data['error'].lower())

    @patch('webres6_api.init_webdriver')
    def test_url_endpoint_selenium_unavailable(self, mock_init):
        """Test /res6/url endpoint when Selenium is unavailable — crawl is queued async, returns 202"""
        mock_init.return_value = (None, 'Could not connect to selenium')

        response = self.client.get('/res6/url(https://example.com)')
        # Crawl is now submitted to background thread; initial response is always 202 (queued)
        self.assertEqual(response.status_code, 202)
        data = json.loads(response.data)
        self.assertIn('error', data)
        self.assertIn('report_id', data)

    def test_report_endpoint_invalid_id(self):
        """Test /res6/report endpoint with invalid ID"""
        response = self.client.get('/res6/report/invalid-id-with-special-chars!@#')
        self.assertEqual(response.status_code, 400)
        data = json.loads(response.data)
        self.assertIn('error', data)

    @patch('webres6_api.check_auth')
    def test_metrics_endpoint_authorized(self, mock_auth):
        """Test /metrics endpoint with authorization"""
        mock_auth.return_value = True
        response = self.client.get('/metrics')
        self.assertEqual(response.status_code, 200)
        # Prometheus metrics are plain text
        self.assertIn('text/plain', response.content_type)


class TestHealthCheckFunctions(unittest.TestCase):
    """Test health check functions"""

    @patch('webres6_api.storage_manager')
    @patch('webres6_api.dnsprobe')
    @patch('webres6_api.check_selenium')
    def test_check_component_health_all_ok(self, mock_selenium, mock_dnsprobe, mock_storage):
        """Test health check when all components are healthy"""
        mock_storage.check_health.return_value = True
        mock_selenium.return_value = (True, 'ok: chrome 120.0')

        # Mock dnsprobe
        mock_dnsprobe.ping.return_value = (True, None)

        status, all_healthy = check_component_health()

        self.assertTrue(all_healthy)
        self.assertEqual(status['storage'], 'ok')
        self.assertEqual(status['dnsprobe'], 'ok')
        self.assertIn('ok', status['selenium'])

    @patch('webres6_api.storage_manager')
    @patch('webres6_api.dnsprobe')
    @patch('webres6_api.check_selenium')
    def test_check_component_health_storage_error(self, mock_selenium, mock_dnsprobe, mock_storage):
        """Test health check when storage fails"""
        mock_storage.check_health.side_effect = Exception('Connection refused')
        mock_selenium.return_value = (True, 'ok: chrome 120.0')
        mock_dnsprobe.ping.return_value = (True, None)

        status, all_healthy = check_component_health()

        self.assertFalse(all_healthy)
        self.assertIn('error', status['storage'])
        self.assertIn('Connection refused', status['storage'])

    @patch('webres6_api.storage_manager')
    @patch('webres6_api.dnsprobe')
    @patch('webres6_api.check_selenium')
    def test_check_component_health_selenium_error(self, mock_selenium, mock_dnsprobe, mock_storage):
        """Test health check when Selenium fails"""
        mock_storage.check_health.return_value = True
        mock_selenium.return_value = (False, 'error: Could not connect to selenium')
        mock_dnsprobe.ping.return_value = (True, None)

        status, all_healthy = check_component_health()

        self.assertFalse(all_healthy)
        self.assertIn('error', status['selenium'])


class TestReportGeneration(unittest.TestCase):
    """Test report generation functions"""

    def test_gen_report_id(self):
        """Test report ID generation"""
        from urllib.parse import urlparse
        url = urlparse('https://example.com')
        ts = datetime.now(timezone.utc)

        report_id = gen_report_id(url, wait=2, timeout=10, ext=None,
                                   screenshot_mode='none', lookup_whois=False,
                                   ts=ts, report_node='testnode')

        self.assertIsInstance(report_id, str)
        self.assertIn('-', report_id)
        # Should contain hex timestamp
        self.assertTrue(report_id.split('-')[0].isalnum())

    def test_gen_report_id_deterministic(self):
        """Test that same inputs produce same report ID"""
        from urllib.parse import urlparse
        url = urlparse('https://example.com')
        ts = datetime(2024, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

        id1 = gen_report_id(url, 2, 10, None, 'none', False, ts, 'node1')
        id2 = gen_report_id(url, 2, 10, None, 'none', False, ts, 'node1')

        self.assertEqual(id1, id2)

    def test_gen_json_structure(self):
        """Test generated JSON structure"""
        from urllib.parse import urlparse
        url = urlparse('https://example.com')
        ts = datetime.now(timezone.utc)

        result = gen_json(url, domain='example.com', hosts={},
                         ipv6_only_ready=True, ipv6_only_score=1.0,
                         ipv6_only_http_score=1.0, ipv6_only_dns_score=1.0,
                         report_id='test-report-id',
                         timestamp=ts)

        # Check required fields
        self.assertEqual(result['ID'], 'test-report-id')
        self.assertEqual(result['url'], 'https://example.com')
        self.assertEqual(result['domain'], 'example.com')
        self.assertTrue(result['ipv6_only_ready'])
        self.assertEqual(result['ipv6_only_score'], 1.0)
        self.assertIsInstance(result['hosts'], dict)

    def test_gen_json_with_error(self):
        """Test JSON generation with error"""
        from urllib.parse import urlparse
        url = urlparse('https://example.com')
        ts = datetime.now(timezone.utc)

        result = gen_json(url, report_id='test-id', timestamp=ts,
                         error='Connection timeout', error_code=503)

        self.assertEqual(result['error'], 'Connection timeout')
        self.assertEqual(result['error_code'], 503)


class TestIPv6Scoring(unittest.TestCase):
    """Test IPv6-only readiness scoring"""

    def test_get_ipv6_only_score_empty_hosts(self):
        """Test scoring with no hosts"""
        score, http_score, dns_score, ready = get_ipv6_only_score({}, 'example.com')

        self.assertIsNone(score)
        self.assertIsNone(http_score)
        self.assertIsNone(dns_score)
        self.assertFalse(ready)

    def test_get_ipv6_only_score_ipv6_only(self):
        """Test scoring with IPv6-only hosts"""
        hosts = {
            'example.com': {
                'ips': {ip_address('2001:db8::1'): {('h2', None): ['https://example.com/']}},
                'dns': {'ipv6_only_ready': True}
            }
        }

        score, http_score, dns_score, ready = get_ipv6_only_score(hosts, 'example.com')

        self.assertEqual(score, 1.0)
        self.assertEqual(http_score, 1.0)
        self.assertEqual(dns_score, 1.0)
        self.assertTrue(ready)

    def test_get_ipv6_only_score_mixed(self):
        """Test scoring with mixed IPv4/IPv6 hosts"""
        hosts = {
            'ipv6.example.com': {
                'ips': {ip_address('2001:db8::1'): {('h2', None): ['https://ipv6.example.com/image.png']}},
                'dns': {'ipv6_only_ready': True}
            },
            'ipv4.example.com': {
                'ips': {ip_address('192.0.2.1'): {('h2', None): ['https://ipv4.example.com/script.js']}},
                'dns': {'ipv6_only_ready': False}
            }
        }

        score, http_score, dns_score, ready = get_ipv6_only_score(hosts, 'ipv6.example.com')

        self.assertEqual(http_score, 0.5)  # 1 IPv6 resource out of 2
        self.assertEqual(dns_score, 0.5)   # 1 IPv6 DNS out of 2
        self.assertEqual(score, 0.5)       # Overall 50%
        self.assertFalse(ready)  # Not ready because of IPv4 host

    def test_get_ipv6_only_score_nat64(self):
        """Test scoring with NAT64 addresses (should count as IPv4)"""
        hosts = {
            'nat64.example.com': {
                'ips': {ip_address('64:ff9b::192.0.2.1'): {('h2', None): ['https://nat64.example.com/']}},
                'dns': {'ipv6_only_ready': True}
            }
        }

        score, http_score, dns_score, ready = get_ipv6_only_score(hosts, 'nat64.example.com')

        self.assertEqual(http_score, 0.0)  # NAT64 doesn't count as native IPv6
        self.assertFalse(ready)

    def test_get_ipv6_only_score_happy_eyeballs(self):
        """A host served only over IPv4 but with a succeeded IPv6 Happy Eyeballs connection counts as IPv6-capable"""
        hosts = {
            'example.com': {
                'ips': {ip_address('192.0.2.1'): {('h2', None): ['https://example.com/']}},
                'happy_eyeballs': {'attempts': [], 'ipv4_succeeded': True, 'ipv6_succeeded': True},
                'dns': {'ipv6_only_ready': True}
            }
        }

        score, http_score, dns_score, ready = get_ipv6_only_score(hosts, 'example.com')

        self.assertEqual(http_score, 1.0)  # IPv6 Happy Eyeballs connection succeeded
        self.assertTrue(ready)


class TestGetIpv6Score(unittest.TestCase):
    """Test get_ipv6_score: share of resources loaded over native IPv6"""

    def test_empty_hosts_returns_none(self):
        self.assertIsNone(get_ipv6_score({}, 'example.com'))

    def test_all_ipv6_returns_1(self):
        hosts = {'example.com': {
            'ips': {ip_address('2001:db8::1'): {('h2', None): ['https://example.com/', 'https://example.com/style.css']}},
        }}
        self.assertEqual(get_ipv6_score(hosts, 'example.com'), 1.0)

    def test_all_ipv4_returns_0(self):
        hosts = {'example.com': {
            'ips': {ip_address('192.0.2.1'): {('h2', None): ['https://example.com/']}},
        }}
        self.assertEqual(get_ipv6_score(hosts, 'example.com'), 0.0)

    def test_mixed_returns_fraction(self):
        hosts = {
            'ipv6.example.com': {
                'ips': {ip_address('2001:db8::1'): {('h2', None): ['https://ipv6.example.com/img.png']}},
            },
            'ipv4.example.com': {
                'ips': {ip_address('192.0.2.1'): {('h2', None): ['https://ipv4.example.com/script.js']}},
            },
        }
        self.assertEqual(get_ipv6_score(hosts, 'ipv6.example.com'), 0.5)

    def test_nat64_does_not_count_as_ipv6(self):
        hosts = {'nat64.example.com': {
            'ips': {ip_address('64:ff9b::192.0.2.1'): {('h2', None): ['https://nat64.example.com/']}},
        }}
        self.assertEqual(get_ipv6_score(hosts, 'nat64.example.com'), 0.0)

    def test_ipv4_mapped_does_not_count_as_ipv6(self):
        hosts = {'example.com': {
            'ips': {ip_address('::ffff:192.0.2.1'): {('h2', None): ['https://example.com/']}},
        }}
        self.assertEqual(get_ipv6_score(hosts, 'example.com'), 0.0)


class TestAuthorizationCheck(unittest.TestCase):
    """Test authorization checking"""

    @patch('webres6_api.admin_api_key', 'secret-key')
    def test_check_auth_with_valid_key(self):
        """Test authorization with valid API key"""
        from flask import Flask
        from werkzeug.test import EnvironBuilder
        from werkzeug.wrappers import Request

        app = Flask(__name__)
        with app.test_request_context('/?key=secret-key'):
            from flask import request
            from webres6_api import check_auth
            self.assertTrue(check_auth(request))

    @patch('webres6_api.admin_api_key', 'secret-key')
    def test_check_auth_with_invalid_key(self):
        """Test authorization with invalid API key"""
        from flask import Flask
        app = Flask(__name__)
        with app.test_request_context('/?key=wrong-key'):
            from flask import request
            from webres6_api import check_auth
            self.assertFalse(check_auth(request))

    @patch('webres6_api.admin_api_key', None)
    def test_check_auth_no_key_configured(self):
        """Test authorization when no key is configured (should allow)"""
        from flask import Flask
        app = Flask(__name__)
        with app.test_request_context('/'):
            from flask import request
            from webres6_api import check_auth
            self.assertTrue(check_auth(request))


class TestHelperFunctions(unittest.TestCase):
    """Test helper functions"""

    def test_validate_url_valid_http(self):
        """Test URL validation with valid HTTP URL"""
        from webres6_api import validate_url
        parsed, error = validate_url('http://example.com')
        self.assertIsNone(error)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.scheme, 'http')

    def test_validate_url_valid_https(self):
        """Test URL validation with valid HTTPS URL"""
        from webres6_api import validate_url
        parsed, error = validate_url('https://example.com')
        self.assertIsNone(error)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.scheme, 'https')

    def test_validate_url_with_port(self):
        """Test URL validation with valid port"""
        from webres6_api import validate_url
        parsed, error = validate_url('https://example.com:8080')
        self.assertIsNone(error)
        self.assertEqual(parsed.port, 8080)

    def test_validate_url_invalid_scheme(self):
        """Test URL validation rejects invalid schemes"""
        from webres6_api import validate_url
        _, error = validate_url('ftp://example.com')
        self.assertIsNotNone(error)
        self.assertIn('scheme', error.lower())

    def test_validate_url_too_long(self):
        """Test URL validation rejects URLs that are too long"""
        from webres6_api import validate_url
        long_url = 'https://example.com/' + 'a' * 3000
        _, error = validate_url(long_url)
        self.assertIsNotNone(error)
        self.assertIn('too long', error.lower())

    def test_validate_url_invalid_port(self):
        """Test URL validation rejects invalid ports"""
        from webres6_api import validate_url
        _, error = validate_url('https://example.com:99999')
        self.assertIsNotNone(error)
        self.assertIn('port', error.lower())

    def test_validate_url_negative_port(self):
        """Test URL validation rejects negative ports"""
        from webres6_api import validate_url
        _, error = validate_url('https://example.com:-1')
        self.assertIsNotNone(error)
        self.assertIn('port', error.lower())

    def test_validate_url_hostname_with_spaces(self):
        """Test URL validation rejects hostnames with spaces"""
        from webres6_api import validate_url
        _, error = validate_url('https://exam ple.com')
        self.assertIsNotNone(error)
        self.assertIn('invalid characters', error.lower())

class TestIsIp(unittest.TestCase):
    """Test is_ip helper"""

    def test_ipv4_address_object(self):
        from webres6_api import is_ip
        self.assertTrue(is_ip(ip_address('1.2.3.4')))

    def test_ipv6_address_object(self):
        from webres6_api import is_ip
        self.assertTrue(is_ip(ip_address('2001:db8::1')))

    def test_string_is_not_ip(self):
        from webres6_api import is_ip
        self.assertFalse(is_ip('1.2.3.4'))

    def test_none_is_not_ip(self):
        from webres6_api import is_ip
        self.assertFalse(is_ip(None))

    def test_int_is_not_ip(self):
        from webres6_api import is_ip
        self.assertFalse(is_ip(42))


class TestDateTimeEncoder(unittest.TestCase):
    """Test DateTimeEncoder JSON encoder"""

    def test_encodes_datetime(self):
        from webres6_api import DateTimeEncoder
        dt = datetime(2024, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
        result = json.dumps({'ts': dt}, cls=DateTimeEncoder)
        self.assertIn('2024-06-01', result)

    def test_other_types_pass_through(self):
        from webres6_api import DateTimeEncoder
        result = json.dumps({'x': 42, 'y': 'hello'}, cls=DateTimeEncoder)
        self.assertIn('42', result)
        self.assertIn('hello', result)

    def test_non_serialisable_raises(self):
        from webres6_api import DateTimeEncoder
        with self.assertRaises(TypeError):
            json.dumps({'x': object()}, cls=DateTimeEncoder)


class TestGenJsonEdgeCases(unittest.TestCase):
    """Test gen_json with various IP address families"""

    def _make_host(self, ip, protocols=None, dns=None):
        ip_obj = ip_address(ip)
        proto_map = {tuple(p): ['https://example.com/'] for p in (protocols or [['tcp', 443]])}
        return {
            'local_part': '',
            'domain_part': 'example.com',
            'ips': {ip_obj: proto_map},
            'dns': dns or {},
            'subject_alt_names': set(),
            'whois': {},
        }

    def _gen(self, hosts):
        from urllib.parse import urlparse
        url = urlparse('https://example.com')
        ts = datetime(2024, 1, 1, tzinfo=timezone.utc)
        return gen_json(url, domain='example.com', hosts=hosts,
                        report_id='test-id', timestamp=ts)

    def test_ipv4_host_address_family(self):
        hosts = {'example.com': self._make_host('1.2.3.4')}
        result = self._gen(hosts)
        ip_entry = result['hosts']['example.com']['ips']['1.2.3.4']
        self.assertEqual(ip_entry['address_family'], 'IPv4')

    def test_ipv6_host_address_family(self):
        hosts = {'example.com': self._make_host('2001:db8::1')}
        result = self._gen(hosts)
        ip_entry = result['hosts']['example.com']['ips']['2001:db8::1']
        self.assertEqual(ip_entry['address_family'], 'IPv6')

    def test_nat64_address_family(self):
        hosts = {'example.com': self._make_host('64:ff9b::1.2.3.4')}
        result = self._gen(hosts)
        # NAT64 address is displayed with embedded IPv4 notation via __str__
        key = list(result['hosts']['example.com']['ips'].keys())[0]
        self.assertEqual(result['hosts']['example.com']['ips'][key]['address_family'], 'NAT64')

    def test_ipv4_mapped_address_family(self):
        hosts = {'example.com': self._make_host('::ffff:1.2.3.4')}
        result = self._gen(hosts)
        key = list(result['hosts']['example.com']['ips'].keys())[0]
        self.assertEqual(result['hosts']['example.com']['ips'][key]['address_family'], 'IPv4')

    def test_non_ip_key_address_family(self):
        from urllib.parse import urlparse
        url = urlparse('https://example.com')
        ts = datetime(2024, 1, 1, tzinfo=timezone.utc)
        # Passing a non-ip key (string) should produce address_family 'None'
        hosts = {
            'example.com': {
                'local_part': '',
                'domain_part': 'example.com',
                'ips': {'not-an-ip': {('tcp', 443): ['https://example.com/']}},
                'dns': {},
                'subject_alt_names': set(),
                'whois': {},
            }
        }
        result = gen_json(url, domain='example.com', hosts=hosts,
                          report_id='test-id', timestamp=ts)
        ip_entry = result['hosts']['example.com']['ips']['not-an-ip']
        self.assertEqual(ip_entry['address_family'], 'None')

    def test_urls_aggregated_per_ip(self):
        ip_obj = ip_address('2001:db8::1')
        hosts = {'example.com': {
            'local_part': '',
            'domain_part': 'example.com',
            'ips': {ip_obj: {
                ('h2', 'TLSv1.3'): ['https://example.com/', 'https://example.com/style.css'],
                ('h3', 'TLSv1.3'): ['https://example.com/'],
            }},
            'dns': {},
            'subject_alt_names': set(),
            'whois': {},
        }}
        result = self._gen(hosts)
        ip_entry = result['hosts']['example.com']['ips']['2001:db8::1']
        # deduplicated across protocols, sorted
        self.assertEqual(ip_entry['urls'], ['https://example.com/', 'https://example.com/style.css'])


        from urllib.parse import urlparse
        url = urlparse('https://example.com')
        ts = datetime(2024, 1, 1, tzinfo=timezone.utc)
        result = gen_json(url, report_id='err-id', timestamp=ts,
                          error='Timeout', error_code=504)
        self.assertEqual(result['error'], 'Timeout')
        self.assertEqual(result['error_code'], 504)
        self.assertIsNone(result['ipv6_only_ready'])


class TestAddDnsprobeInfo(unittest.TestCase):
    """Test add_dnsprobe_info with mocked executor"""

    def setUp(self):
        self.url = 'https://example.com'

    def _make_hosts(self, hostname='example.com'):
        return {
            hostname: {
                'ips': {ip_address('2001:db8::1'): {('h2', None): [f'https://{hostname}/']}},
                'local_part': '',
                'domain_part': hostname,
                'subject_alt_names': set(),
                'whois': {},
            }
        }

    @patch('webres6_api.dnsprobe_executor')
    @patch('webres6_api.dnsprobe')
    def test_empty_hosts_returns_zero(self, mock_dnsprobe, mock_executor):
        from webres6_api import add_dnsprobe_info
        total = add_dnsprobe_info({})
        self.assertEqual(total, 0)
        mock_executor.submit.assert_not_called()

    @patch('webres6_api.dnsprobe_executor')
    @patch('webres6_api.dnsprobe')
    def test_success_result_sets_ipv6_ready(self, mock_dnsprobe, mock_executor):
        from webres6_api import add_dnsprobe_info
        from concurrent.futures import Future
        hosts = self._make_hosts()

        future = Future()
        future.set_result({'success': True, 'rcode': 'no error'})
        mock_executor.submit.return_value = future

        total = add_dnsprobe_info(hosts)
        self.assertEqual(total, 1)
        self.assertTrue(hosts['example.com']['dns']['ipv6_only_ready'])

    @patch('webres6_api.dnsprobe_executor')
    @patch('webres6_api.dnsprobe')
    def test_servfail_sets_not_ready(self, mock_dnsprobe, mock_executor):
        from webres6_api import add_dnsprobe_info
        from concurrent.futures import Future
        hosts = self._make_hosts()

        future = Future()
        future.set_result({'success': False, 'rcode': 'serv fail'})
        mock_executor.submit.return_value = future

        add_dnsprobe_info(hosts)
        self.assertFalse(hosts['example.com']['dns']['ipv6_only_ready'])

    @patch('webres6_api.dnsprobe_executor')
    @patch('webres6_api.dnsprobe')
    def test_inconclusive_rcode_leaves_no_flag(self, mock_dnsprobe, mock_executor):
        from webres6_api import add_dnsprobe_info
        from concurrent.futures import Future
        hosts = self._make_hosts()

        future = Future()
        future.set_result({'success': False, 'rcode': 'nx domain'})
        mock_executor.submit.return_value = future

        add_dnsprobe_info(hosts)
        self.assertNotIn('ipv6_only_ready', hosts['example.com']['dns'])


if __name__ == '__main__':
    # Run tests with verbose output
    unittest.main(verbosity=2)
