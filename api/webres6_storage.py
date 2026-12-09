#!/usr/bin/env python3
#
# SPDX-FileCopyrightText: 2026 SAP SE and IPv6 Web Resource Checker contributors
#
# SPDX-License-Identifier: Apache-2.0
#

from compression import gzip
import json
import os
import sys
import platform
from datetime import datetime, timezone, timedelta
from ipaddress import ip_address
import valkey
import boto3

# OpenTelemetry imports
from opentelemetry import trace
from opentelemetry.trace import Status, StatusCode
from opentelemetry.instrumentation.botocore import BotocoreInstrumentor
from opentelemetry.instrumentation.valkey import ValkeyInstrumentor


# Get tracer instance & instrument libraries
tracer = trace.get_tracer(__name__)
BotocoreInstrumentor().instrument()
ValkeyInstrumentor().instrument()

class DateTimeEncoder(json.JSONEncoder):
    def default(self, obj):
        if isinstance(obj, datetime):
            return obj.isoformat()
        return super().default(obj)

# Storage abstraction for cache/archive
class StorageManager:

    whois_cache_ttl = 3600
    result_archive_ttl = 3600*24
    url_expiry = 0
    url_template = './report/{report_id}'

    def can_archive(self):
        pass

    def can_persist(self):
        pass

    def check_url_template(self):
        if not self.url_template or self.url_template.strip() == '':
            print("WARNING: url_template is not set, URL generation will fail!", file=sys.stderr)
            return False
        if '{report_id}' not in self.url_template:
            print(f"WARNING: url_template \"{self.url_template}\" does not contain '{{report_id}}' placeholder, URL generation may fail!", file=sys.stderr)
            return False
        else:
            return True
    
    def archive_result(self, report_id, data):
        pass

    def list_archived_reports(self):
        pass

    def retrieve_result(self, report_id):
        pass

    def retrieve_result_url(self, report_id):
        return None
    
    def put_result_cacheline(self, cache_key, data, ttl, overwrite=True):
        pass

    def delete_result_cacheline(self, cache_key):
        pass

    def get_result_cacheline(self, cache_key):
        pass

    def put_whois_cacheline(self, ip, data):
        pass

    def get_whois_cacheline(self, ip):
        pass

    def whois_cache_size(self):
        pass

    def check_health(self):
        """Check if the storage backend is healthy and accessible.

        Returns:
            bool: True if healthy, raises exception if not
        """
        pass

    def put_scorecard(self, scorecard):
        pass

    def get_scorecards(self, max_entries=23):
        pass


# Local storage manager for file based cache/archive
class LocalStorageManager(StorageManager):

    whois_cache = {}
    result_cache = {}
    local_cache_dir = None
    local_archive_dir = None
    max_scorecards = 0
    scorecards = []

    def __init__(self, whois_cache_ttl=3600*24, result_archive_ttl=3600*24, cache_dir=None, archive_dir=None, max_scorecards=128):
        self.whois_cache_ttl = whois_cache_ttl
        self.result_archive_ttl = result_archive_ttl
        self.max_scorecards = max_scorecards
        # check cache dir
        if cache_dir and os.path.isdir(cache_dir):
            self.local_cache_dir = cache_dir
            self._load()
        elif cache_dir:
            print(f"WARNING: local cache dir \"{cache_dir}\" does not exist - deactivating cache-persist", file=sys.stderr)
        # setup archive dir in cache dir if not specified
        if not archive_dir and cache_dir:
            archive_dir = os.path.join(cache_dir, 'reports')
            if not os.path.exists(archive_dir):
                os.makedirs(archive_dir)
                print(f"created local archive dir \"{archive_dir}\"", file=sys.stderr)
                # migrate existing report files in cache dir if any
                for file in os.listdir(cache_dir):
                    if file.startswith("report-") and file.endswith(".json"):
                        src = os.path.join(cache_dir, file)
                        dst = os.path.join(archive_dir, file)
                        os.rename(src, dst)
                        print(f"migrated report file \"{src}\" to \"{dst}\"", file=sys.stderr)
        if archive_dir and os.path.isdir(archive_dir):
            self.local_archive_dir = archive_dir
        else:
            print(f"WARNING: local archive dir \"{archive_dir}\" does not exist - deactivating archive", file=sys.stderr)

    def print_warnings(self):
        # warn about limitations
        print("WARNING: LocalStorageManager is not suitable for production use!", file=sys.stderr)
        print("         - No multi-instance synchronization", file=sys.stderr)
        print("         - Use /admin/persist to manually persists cache", file=sys.stderr)
        print("         - Use /admin/expire or --expire to manually expire cache", file=sys.stderr)

    def can_archive(self):
        return self.local_archive_dir is not None

    @tracer.start_as_current_span("storage.archive_result")
    def archive_result(self, report_id, data):
        span = trace.get_current_span()
        span.set_attributes({
            "webres6.report_id": report_id,
            "webres6.storage.backend": "local",
            "webres6.storage.operation": "archive",
        })
        result = False
        if self.local_archive_dir:
            try:
                file = os.path.join(self.local_archive_dir, f"report-{report_id}.json")
                span.set_attribute("webres6.storage.filename", file)
                with open(file, 'w', encoding='utf-8') as f:
                    json.dump(data, f, cls=DateTimeEncoder, ensure_ascii=False)
                result = True
            except Exception as e:
                print(f"WARNING: failed archiving result {report_id} to local cache: {e}", file=sys.stderr)
        span.set_attribute("webres6.storage.success", result)
        return result

    def list_archived_reports(self):
        if not self.local_archive_dir:
            return []
        try:
            files = os.listdir(self.local_archive_dir)
            report_ids = [file[len("report-"):-len(".json")] for file in files if file.startswith("report-") and file.endswith(".json")]
            return report_ids
        except Exception as e:
            print(f"WARNING: failed listing archived reports from local storage: {e}", file=sys.stderr)
            return []

    @tracer.start_as_current_span("storage.retrieve_result")
    def retrieve_result(self, report_id):
        span = trace.get_current_span()
        span.set_attributes({
            "webres6.report_id": report_id,
            "webres6.storage.backend": "local",
            "webres6.storage.operation": "retrieve",
        })
        result = None
        if self.local_archive_dir:
            try:
                file = os.path.join(self.local_archive_dir, f"report-{report_id}.json")
                span.set_attribute("webres6.storage.filename", file)
                if os.path.exists(file):
                    with open(file, 'r', encoding='utf-8') as f:
                        result = json.load(f)
                        result['ts'] = datetime.fromisoformat(result['ts'])
            except Exception as e:
                print(f"WARNING: failed retrieving archived result {report_id} from local storage: {e}", file=sys.stderr)
        span.set_attribute("webres6.storage.success", result is not None)
        return result

    def put_result_cacheline(self, cache_key, data, ttl, overwrite=True):
        if overwrite or cache_key not in self.result_cache:
            data['expiry'] = datetime.now(timezone.utc) + timedelta(seconds=ttl)
            self.result_cache[cache_key] = data
            return True
        return False

    def delete_result_cacheline(self, cache_key):
        if cache_key in self.result_cache:
            del self.result_cache[cache_key]
        return True

    def get_result_cacheline(self, cache_key):
        if cache_key in self.result_cache:
            result = self.result_cache[cache_key]
            if datetime.now(timezone.utc) > result['expiry']:
                del self.result_cache[cache_key]
                return None
            return self.result_cache[cache_key]
        return None

    def put_whois_cacheline(self, ip, data):
        self.whois_cache[ip] = data
        return True

    def get_whois_cacheline(self, ip):
        if ip in self.whois_cache:
            result = self.whois_cache[ip]
            if datetime.now(timezone.utc) > result['ts'] + timedelta(seconds=self.whois_cache_ttl):
                del self.whois_cache[ip]
                return None
            return self.whois_cache[ip]
        return None

    def whois_cache_size(self):
        return len(self.whois_cache)

    def check_health(self):
        """Check if the local storage is healthy and accessible.

        Returns:
            bool: True if healthy, raises exception if not
        """
        # Check if we can access the archive directory
        if self.local_archive_dir and not os.path.isdir(self.local_archive_dir):
            raise Exception(f"Archive directory {self.local_archive_dir} is not accessible")
        # Check if we can access the cache directory
        if self.local_cache_dir and not os.path.isdir(self.local_cache_dir):
            raise Exception(f"Cache directory {self.local_cache_dir} is not accessible")
        return True

    def put_scorecard(self, scorecard):
        self.scorecards.append(scorecard)
        # keep only the latest max_scorecards entries
        if len(self.scorecards) > self.max_scorecards:
            self.scorecards.pop(0)
        return True

    def get_scorecards(self, max_entries=0):
        if max_entries == 0 or max_entries >= len(self.scorecards):
            return self.scorecards
        return self.scorecards[-max_entries:]

    def can_persist(self):
        """ check if local cache persistence is enabled """
        return self.local_cache_dir is not None

    def persist(self):
        """ persist local cache to disk """
        if not self.local_cache_dir:
            return False
        try:
            file = os.path.join(self.local_cache_dir, f"whois-cache.json")
            with open(file, 'w', encoding='utf-8') as f:
                whois_out = {}
                for ip in self.whois_cache:
                    whois_out[str(ip)] = self.whois_cache[ip]
                json.dump(whois_out, f, cls=DateTimeEncoder, ensure_ascii=False)
                f.close()
            file = os.path.join(self.local_cache_dir, f"result-cache.json")
            with open(file, 'w', encoding='utf-8') as f:
                json.dump(self.result_cache, f, cls=DateTimeEncoder, ensure_ascii=False)
                f.close()
            file = os.path.join(self.local_cache_dir, f"scorecards.json")
            with open(file, 'w', encoding='utf-8') as f:
                json.dump(self.scorecards, f, cls=DateTimeEncoder, ensure_ascii=False)
                f.close()
            return True 
        except Exception as e:
            print(f"WARNING: failed persisting whois cache to local storage: {e}", file=sys.stderr)
            return False

    def expire(self):
        # expire old result cache entries
        print ("Expiring result cache entries... ", file=sys.stderr, end='', flush=True)
        now = datetime.now(timezone.utc)
        result_cache_expired = 0
        for key in [key for key in self.result_cache.keys() if now > self.result_cache[key]['expiry']]:
            del self.result_cache[key]
            result_cache_expired += 1
        print(f"done, expired {result_cache_expired} entries.", file=sys.stderr)

        # expire old whois cache entries
        print ("Expiring whois cache entries... ", file=sys.stderr, end='', flush=True)
        threshold = now - timedelta(seconds=self.whois_cache_ttl)
        whois_cache_expired = 0
        for key in [key for key in self.whois_cache.keys() if self.whois_cache[key]['ts'] < threshold]:
            del self.whois_cache[key]
            whois_cache_expired += 1
        print(f"done, expired {whois_cache_expired} entries.", file=sys.stderr)

        # expire old scorecards
        print ("Expiring scorecards... ", file=sys.stderr, end='', flush=True)
        deadline = now - timedelta(seconds=self.result_archive_ttl)
        scorecards_expired = 0
        for scorecard in [scorecard for scorecard in self.scorecards if scorecard['ts'] < deadline]:
            self.scorecards.remove(scorecard)
            scorecards_expired += 1
        print(f"done, expired {scorecards_expired} entries.", file=sys.stderr)

        # expire old archive files
        print ("Expiring archived report files", file=sys.stderr, end='', flush=True)
        threshold = now - timedelta(seconds=self.result_archive_ttl)
        report_cached_expired = 0
        if self.local_archive_dir:
            for file in os.listdir(self.local_archive_dir):
                if file.startswith("report-") and file.endswith(".json"):
                    file_path = os.path.join(self.local_archive_dir, file)
                    print('.', end='', flush=True)
                    try:
                        with open(file_path, 'r', encoding='utf-8') as f:
                            data = json.load(f)
                            data['ts'] = datetime.fromisoformat(data['ts'])
                            f.close()
                        if data['ts'] < threshold:
                            os.remove(file_path)
                            report_cached_expired += 1
                    except Exception as e:
                        print(f"WARNING: failed expiring archived report file {file_path}: {e}", file=sys.stderr)
        print(f" done, expired {report_cached_expired} entries.", file=sys.stderr)

        # return number of expired entries
        return result_cache_expired + whois_cache_expired + scorecards_expired + report_cached_expired

    def _load(self):
        """ load local cache from disk """
        if not self.local_cache_dir:
            return False
        try:
            # read whois cache
            file = os.path.join(self.local_cache_dir, f"whois-cache.json")
            if os.path.exists(file):
                with open(file, 'r', encoding='utf-8') as f:
                    whois_in = json.load(f)
                    for ip_str in whois_in:
                        ip = ip_address(ip_str)
                        self.whois_cache[ip] = whois_in[ip_str]
                    f.close()
                print(f"read {len(self.whois_cache)} whois cache entries from local storage", file=sys.stderr)
                # fix timestamps in whois cache
                for ip in self.whois_cache:
                    self.whois_cache[ip]['ts'] = datetime.fromisoformat(self.whois_cache[ip]['ts'])
            # read result cache
            file = os.path.join(self.local_cache_dir, f"result-cache.json")
            if os.path.exists(file):
                with open(file, 'r', encoding='utf-8') as f:
                    self.result_cache = json.load(f)
                    f.close()
                print(f"read {len(self.result_cache)} result cache entries from local storage", file=sys.stderr)
                # fix timestamps in result cache
                for key in self.result_cache:
                    self.result_cache[key]['ts'] = datetime.fromisoformat(self.result_cache[key]['ts'])
                    self.result_cache[key]['expiry'] = datetime.fromisoformat(self.result_cache[key]['expiry'])
            # read scorecards
            file = os.path.join(self.local_cache_dir, f"scorecards.json")
            if os.path.exists(file):
                with open(file, 'r', encoding='utf-8') as f:
                    self.scorecards = json.load(f)
                    f.close()
                print(f"read {len(self.scorecards)} scorecards from local storage", file=sys.stderr)
                # fix timestamps in scorecards
                for scorecard in self.scorecards:
                    scorecard['ts'] = datetime.fromisoformat(scorecard['ts'])
            return True
        except Exception as e:
            print(f"WARNING: failed loading whois cache from local storage: {e}", file=sys.stderr)
            return False


# Valkey storage manager for cache/archive
class ValkeyStorageManager(StorageManager):

    valkey_client = None
    whois_mem_cache = {}
    whois_mem_cache_size_max = 0

    def __init__(self, whois_cache_ttl, result_archive_ttl, valkey_url, whois_mem_cache_size_max=2048, valkey_username=None, valkey_password=None):
        self.whois_cache_ttl = whois_cache_ttl
        self.result_archive_ttl = result_archive_ttl
        self.whois_mem_cache_size_max = whois_mem_cache_size_max

        # initialize valkey client if valkey url is set
        if valkey_url and valkey_url.strip() != '':
            self.valkey_client = valkey.from_url(valkey_url, decode_responses=False,
                                                 username=valkey_username or None,
                                                 password=valkey_password or None)
        if not self.valkey_client:
            print("ERROR: ValkeyStorageManager requires a valid Valkey URL!", file=sys.stderr)
            return None

    def can_archive(self):
        return True

    @tracer.start_as_current_span("storage.archive_result")
    def archive_result(self, report_id, data):
        span = trace.get_current_span()
        span.set_attributes({
            "webres6.report_id": report_id,
            "webres6.storage.backend": "valkey",
            "webres6.storage.operation": "archive",
        })
        result = False
        try:
            self.valkey_client.set(f"webres6:archive:{report_id}", json.dumps(data, cls=DateTimeEncoder).encode('utf-8'), ex=self.result_archive_ttl)
            result = True
        except Exception as e:
            print(f"WARNING: failed archiving result {report_id} to valkey: {e}", file=sys.stderr)
        span.set_attribute("webres6.storage.success", result)
        return result

    def list_archived_reports(self):
        try:
            keys = self.valkey_client.keys("webres6:archive:*")
            report_ids = [key.decode('utf-8').split(":")[-1] for key in keys]
            return report_ids
        except Exception as e:
            print(f"WARNING: failed listing archived reports from valkey: {e}", file=sys.stderr)
            return []

    @tracer.start_as_current_span("storage.retrieve_result")
    def retrieve_result(self, report_id):
        span = trace.get_current_span()
        span.set_attributes({
            "webres6.report_id": report_id,
            "webres6.storage.backend": "valkey",
            "webres6.storage.operation": "retrieve",
        })
        result = None
        try:
            cached_data = self.valkey_client.get(f"webres6:archive:{report_id}")
            if cached_data:
                result = json.loads(cached_data)
                result['ts'] = datetime.fromisoformat(result['ts'])
        except Exception as e:
            print(f"WARNING: failed retrieving archived result {report_id} from valkey: {e}", file=sys.stderr)
        span.set_attribute("webres6.storage.found", result is not None)
        return result

    @tracer.start_as_current_span("storage.put_cache")
    def put_result_cacheline(self, cache_key, data, ttl, overwrite=True):
        span = trace.get_current_span()
        span.set_attributes({
            "webres6.result_cache.key": cache_key,
            "webres6.storage.backend": "valkey",
            "webres6.storage.ttl": ttl,
        })
        result = False
        try:
            self.valkey_client.set(f"webres6:cache:{cache_key}", json.dumps(data, cls=DateTimeEncoder).encode('utf-8'), ex=ttl, nx=(not overwrite))
            result = True
        except Exception as e:
            print(f"WARNING: failed putting cacheline {cache_key} to valkey: {e}", file=sys.stderr)
        span.set_attribute("webres6.storage.success", result)
        return result

    @tracer.start_as_current_span("storage.delete_result_cacheline")
    def delete_result_cacheline(self, cache_key):
        span = trace.get_current_span()
        span.set_attributes({
            "webres6.result_cache.key": cache_key,
            "webres6.storage.backend": "valkey",
            "webres6.storage.operation": "delete",
        })
        try:
            self.valkey_client.delete(f"webres6:cache:{cache_key}")
            return True
        except Exception as e:
            print(f"WARNING: failed deleting cacheline {cache_key} from valkey: {e}", file=sys.stderr)
            return False

    @tracer.start_as_current_span("storage.get_cache")
    def get_result_cacheline(self, cache_key):
        span = trace.get_current_span()
        span.set_attributes({
            "webres6.result_cache.key": cache_key,
            "webres6.storage.backend": "valkey",
        })
        result = None
        try:
            cached_data = self.valkey_client.get(f"webres6:cache:{cache_key}")
            if cached_data:
                result = json.loads(cached_data)
                result['ts'] = datetime.fromisoformat(result['ts'])
        except Exception as e:
            print(f"WARNING: failed getting cacheline {cache_key} from valkey: {e}", file=sys.stderr)
        span.set_attribute("webres6.cache_hit", result is not None)
        return result

    @tracer.start_as_current_span("storage.put_whois_cacheline")
    def put_whois_cacheline(self, ip, data):
        span = trace.get_current_span()
        span.set_attributes({
            "webres6.whois_cache.key": f"{ip}",
            "webres6.storage.backend": "valkey",
            "webres6.storage.operation": "put",
        })
        # calculate TTL based on timestamp in data
        age = datetime.now(timezone.utc) - data['ts']
        ttl = max(0, self.whois_cache_ttl - int(age.total_seconds()))
        # add to in-memory cache 
        self._put_whois_mem_cacheline(ip, data)
        # add to valkey cache
        try:
            self.valkey_client.set(f"webres6:whois:{ip}", json.dumps(data, cls=DateTimeEncoder).encode('utf-8'), ex=ttl)
            return True
        except Exception as e:
            print(f"WARNING: failed putting whois cacheline for {ip} to valkey: {e}", file=sys.stderr)
            return False

    def _put_whois_mem_cacheline(self, ip, data):
        # if cache is full, evict expired and oldest entries
        if self.whois_mem_cache_size_max == 0:
            return False
        if len(self.whois_mem_cache) >= self.whois_mem_cache_size_max:
            # just flush the cache -- re-filling it from valkey is not too expensive
            self.whois_mem_cache.clear()
        self.whois_mem_cache[ip] = data
        return True

    @tracer.start_as_current_span("storage.get_whois_cacheline")
    def get_whois_cacheline(self, ip):
        span = trace.get_current_span()
        span.set_attributes({
            "webres6.whois_cache.key": f"{ip}",
            "webres6.storage.backend": "valkey",
            "webres6.storage.operation": "get",
        })
        # check in-memory cache first
        if ip in self.whois_mem_cache:
            result = self.whois_mem_cache[ip]
            if datetime.now(timezone.utc) > result['ts'] + timedelta(seconds=self.whois_cache_ttl):
                del self.whois_mem_cache[ip]
            else:
                return result
        # check valkey cache next
        try:
            cached_data = self.valkey_client.get(f"webres6:whois:{ip}")
            if cached_data:
                data = json.loads(cached_data)
                data['ts'] = datetime.fromisoformat(data['ts'])
                return data
            else:
                return None
        except Exception as e:
            print(f"WARNING: failed getting whois cacheline for {ip} from valkey: {e}", file=sys.stderr)
            return None

    def whois_cache_size(self):
        return len(self.whois_mem_cache)

    def check_health(self):
        """Check if the Valkey connection is healthy.

        Returns:
            bool: True if healthy, raises exception if not
        """
        if not self.valkey_client:
            raise Exception("Valkey client is not initialized")
        # Try to ping the Valkey server
        result = self.valkey_client.ping()
        if not result:
            raise Exception("Valkey ping returned False")
        return True

    @tracer.start_as_current_span("storage.put_scorecard")
    def put_scorecard(self, scorecard):
        span = trace.get_current_span()
        span.set_attributes({
            "webres6.storage.backend": "valkey",
            "webres6.storage.operation": "put",
        })
        try:
            self.valkey_client.lpush("webres6:scorecards", json.dumps(scorecard, cls=DateTimeEncoder).encode('utf-8'))
            return True
        except Exception as e:
            print(f"WARNING: failed putting scorecard to valkey: {e}", file=sys.stderr)
            return False
        
    @tracer.start_as_current_span("storage.get_scorecards")
    def get_scorecards(self, max_entries=23):
        span = trace.get_current_span()
        span.set_attributes({
            "webres6.storage.backend": "valkey",
            "webres6.storage.operation": "get",
        })
        deadline = datetime.now(timezone.utc) - timedelta(seconds=self.result_archive_ttl)
        try:
            raw_scorecards = self.valkey_client.lrange("webres6:scorecards", 0, max_entries - 1)
            scorecards = []
            for raw in raw_scorecards:
                scorecard = json.loads(raw)
                scorecard['ts'] = datetime.fromisoformat(scorecard['ts'])
                # only include non-expired scorecards
                if scorecard['ts'] > deadline:
                    scorecards.append(scorecard)
            span.set_attributes({
                "webres6.scorecards_requested": max_entries,
                "webres6.scorecards_read": len(raw_scorecards),
                "webres6.scorecards_returned": len(scorecards),
                "webres6.scorecards_expired": len(raw_scorecards) - len(scorecards),
            })
            return scorecards
        except Exception as e:
            print(f"WARNING: failed getting scorecards from valkey: {e}", file=sys.stderr)
            return []

    @tracer.start_as_current_span("storage.expire_scorecards")
    def _expire_scorecards(self):
        span = trace.get_current_span()
        try:
            deadline = datetime.now(timezone.utc) - timedelta(seconds=self.result_archive_ttl)
            len = self.valkey_client.llen("webres6:scorecards")
            idx = len // 2
            while len > 1:
                if item := self.valkey_client.lindex("webres6:scorecards", idx):
                    scorecard = json.loads(item)
                    scorecard_ts = datetime.fromisoformat(scorecard['ts'])
                    if scorecard_ts < deadline:
                        # remove this and all older entries
                        self.valkey_client.ltrim("webres6:scorecards", idx, - 1)
                        # continue binary search in left half
                        len = len//2
                        idx -= len//2
                    else:
                        # move to right half
                        len = len//2
                        idx += len//2
                else:
                    print(f"WARNING: failed getting scorecard at index {idx} from valkey during expiry", file=sys.stderr)
                    break
            removed = len - idx
            span.set_attributes({
                "storage.backend": "valkey",
                "storage.scorecards_removed": removed,
            })
            return removed
        except Exception as e:
            span.record_exception(e)
            span.set_status(Status(StatusCode.ERROR, str(e)))
            print(f"WARNING: failed expiring scorecards from valkey: {e}", file=sys.stderr)
            return None

    def expire(self):
        # Valkey handles expiration automatically via TTLs
        # only need to clear old scorecards
        return self._expire_scorecards()

class ValkeyFileHybridStorageManager(ValkeyStorageManager):
    """ Hybrid storage manager that uses Valkey for main storage
        and file system for persistence of the result archive. 
    """

    local_storage_manager = None

    def __init__(self, whois_cache_ttl, result_archive_ttl, valkey_url, archive_dir=None, result_cdn_template=None, whois_mem_cache_size_max=2048, valkey_username=None, valkey_password=None):
        super().__init__(whois_cache_ttl, result_archive_ttl, valkey_url, whois_mem_cache_size_max, valkey_username, valkey_password)
        if archive_dir and os.path.isdir(archive_dir):
            self.local_storage_manager = LocalStorageManager(whois_cache_ttl=whois_cache_ttl, result_archive_ttl=result_archive_ttl,
                                                              cache_dir=None, archive_dir=archive_dir)
        if result_cdn_template and result_cdn_template.strip() != '':
            self.url_template = result_cdn_template

    def can_archive(self):
        return self.local_storage_manager.can_archive()

    def archive_result(self, report_id, data):
        return self.local_storage_manager.archive_result(report_id, data)

    def list_archived_reports(self):
        return self.local_storage_manager.list_archived_reports()

    def retrieve_result(self, report_id):
        return self.local_storage_manager.retrieve_result(report_id)

    def expire(self):
        expired = super().expire()
        expired += self.local_storage_manager.expire()
        return expired

    def check_health(self):
        return super().check_health() and self.local_storage_manager.check_health()


class ValkeyS3HybridStorageManager(ValkeyStorageManager):
    """ Hybrid storage manager that uses Valkey for cache and S3 for archive.
    """

    s3_client = None
    s3_bucket = None
    s3_delivery_strategy = None

    def __init__(self, whois_cache_ttl, result_archive_ttl, valkey_url, s3_bucket, s3_endpoint, s3_delivery_strategy = 'presigned', s3_presigned_url_expiry=3600, result_cdn_template=None, whois_mem_cache_size_max=2048, valkey_username=None, valkey_password=None):
        super().__init__(whois_cache_ttl, result_archive_ttl, valkey_url, whois_mem_cache_size_max, valkey_username, valkey_password)
        self.url_expiry = s3_presigned_url_expiry
        self.s3_client = boto3.client('s3', endpoint_url=s3_endpoint)
        self.s3_bucket = s3_bucket
        if s3_delivery_strategy not in ['public', 'presigned', 'private']:
            print(f"WARNING: invalid s3_delivery_strategy {s3_delivery_strategy}, defaulting to 'presigned'", file=sys.stderr)
            s3_delivery_strategy = 'presigned'
        self.s3_delivery_strategy = s3_delivery_strategy
        # update url_template
        if result_cdn_template and result_cdn_template.strip() != '':
            self.url_template = result_cdn_template
        elif s3_delivery_strategy == 'public':
            self.url_template = f"{self.s3_client.meta.endpoint_url}/{self.s3_bucket}/report-{{report_id}}.json"

    def can_archive(self):
        return True

    def _make_s3_key(self, report_id):
        return f"report-{report_id}.json"
    
    @tracer.start_as_current_span("storage.archive_result")
    def archive_result(self, report_id, data):
        span = trace.get_current_span()
        span.set_attributes({
            "webres6.report_id": report_id,
            "webres6.storage.backend": "s3",
            "webres6.storage.operation": "archive",
        })
        date = datetime.now(timezone.utc) + timedelta(seconds=self.result_archive_ttl)
        try:
            self.s3_client.put_object(Bucket=self.s3_bucket, Key=self._make_s3_key(report_id),
                                      Body=gzip.compress(json.dumps(data, cls=DateTimeEncoder).encode('utf-8'), compresslevel=8),
                                      ContentType='application/json; charset=utf-8', ContentEncoding='gzip', 
                                      Expires=date, CacheControl=f'public, immutable')
            return True
        except Exception as e:
            print(f"WARNING: failed archiving result {report_id} to S3: {e}", file=sys.stderr)
            return False

    def list_archived_reports(self):
        try:
            response = self.s3_client.list_objects_v2(Bucket=self.s3_bucket, Prefix='report-')
            report_ids = []
            if 'Contents' in response:
                for obj in response['Contents']:
                    key = obj['Key']
                    if key.startswith("report-") and key.endswith(".json"):
                        report_id = key[len("report-"):-len(".json")]
                        report_ids.append(report_id)
            return report_ids
        except Exception as e:
            print(f"WARNING: failed listing archived reports from S3: {e}", file=sys.stderr)
            return []

    @tracer.start_as_current_span("storage.retrieve_result")
    def retrieve_result(self, report_id):
        span = trace.get_current_span()
        span.set_attributes({
            "webres6.report_id": report_id,
            "webres6.storage.backend": "s3",
            "webres6.storage.operation": "retrieve",
        })
        try:
            response = self.s3_client.get_object(Bucket=self.s3_bucket, Key=self._make_s3_key(report_id))
            if 'Body' in response:
                if response.get('ContentEncoding', '') == 'gzip':
                    body = gzip.decompress(response['Body'].read())
                else:
                    body = response['Body'].read()
                data = json.loads(body)
                data['ts'] = datetime.fromisoformat(data['ts'])
                return data
            else:
                return None
        except Exception as e:
            print(f"WARNING: failed retrieving archived result {report_id} from S3: {e}", file=sys.stderr)
            return None

    @tracer.start_as_current_span("storage.retrieve_result_url")
    def retrieve_result_url(self, report_id):
        span = trace.get_current_span()
        span.set_attributes({
            "webres6.report_id": report_id,
            "webres6.storage.backend": "s3",
            "webres6.storage.operation": "retrieve_url",
            "webres6.storage.s3_delivery_strategy": self.s3_delivery_strategy,
        })
        if self.s3_delivery_strategy == 'public':
            return f"{self.s3_client.meta.endpoint_url}/{self.s3_bucket}/{self._make_s3_key(report_id)}"
        elif self.s3_delivery_strategy == 'private':
            return None
        # self.s3_delivery_strategy == 'presigned':
        try:
            # check for cached URL in valkey first
            if response := super().get_result_cacheline(f"s3report:{report_id}"):
                return response
            # generate a presigned URL for the S3 object with the specified expiry time
            response = self.s3_client.generate_presigned_url('get_object',
                                                        Params={'Bucket': self.s3_bucket, 'Key': self._make_s3_key(report_id)},
                                                        ExpiresIn=self.url_expiry)
            if response:
                # cache the URL in valkey for future requests
                super().put_result_cacheline(f"s3report:{report_id}", response, ttl=self.url_expiry-5, overwrite=True)
            return response
        except Exception as e:
            print(f"WARNING: failed getting presigned archive url for {report_id} from S3: {e}", file=sys.stderr)
            return None

    def check_health(self):
        # Check Valkey connection
        if not super().check_health():
            return False

        # Check S3 connection by listing bucket
        if self.s3_client and self.s3_bucket:
            try:
                self.s3_client.head_bucket(Bucket=self.s3_bucket)
            except Exception as e:
                raise Exception(f"S3 bucket {self.s3_bucket} is not accessible: {e}")
        return True


# Scoreboard management
class Scoreboard:
    def __init__(self, storage_manager=None):
        self.storage_manager = storage_manager

    def enter(self, report):
        """ Enter a new report into the scoreboard.
            If the scoreboard exceeds max_entries, remove the oldest entry.
        """

        if report.get('error', None) is not None:
            return  # do not enter errored reports

        scorecard = {
            'report_id': report.get('ID', None),
            'ts': report.get('ts', None),
            'url': report.get('url', None),
            'domain': report.get('domain', None),
            'ipv6_score': report.get('ipv6_score', None),
            'ipv6_only_score': report.get('ipv6_only_score', None),
            'ipv6_only_dns_score': report.get('ipv6_only_dns_score', None),
            'ipv6_only_http_score': report.get('ipv6_only_http_score', None),
            'ipv6_only_ready': report.get('ipv6_only_ready', False),
        }

        return self.storage_manager.put_scorecard(scorecard)

    def get_entries(self, limit=12):
        """ Return the current scoreboard entries.
        """
        return self.storage_manager.get_scorecards(max_entries=limit)


def export_scoreboard_entries(storage_manager, file=None):
    """ Export the current scoreboard entries to stdout as JSON.
    """
    entries = storage_manager.get_scorecards(max_entries=0)
    if file and file.startswith('s3:'):
        endpoint, bucket, key = file[3:].rsplit('/', 2)
        if not bucket or not endpoint:
            print(f"ERROR: invalid S3 path \"{file}\" for exporting scoreboard entries – format is s3:<endpoint>/<bucket>/[<key>]", file=sys.stderr)
            return
        if not key:
            key = f"scoreboard-{datetime.now(timezone.utc).strftime('%Y-%m-%d-%H%M%SZ')}-{platform.node().split('.')[0]}.json"
        s3_client = boto3.client('s3', endpoint_url=endpoint)
        print(f"Exporting scoreboard entries to S3 endpoint {endpoint} bucket {bucket} key {key} ...", file=sys.stderr)
        s3_client.put_object(Bucket=bucket, Key=key,
                             Body=gzip.compress(json.dumps(entries, cls=DateTimeEncoder, ensure_ascii=False).encode('utf-8'), compresslevel=8),
                             ContentType='application/json; charset=utf-8', ContentEncoding='gzip')
        print("Export completed.", file=sys.stderr)
    else:
        if file and os.path.isdir(file):
            file = os.path.join(file, f"scoreboard-{datetime.now(timezone.utc).strftime('%Y-%m-%d-%H%M%SZ')}-{platform.node().split('.')[0]}.json")
        with (sys.stdout if file is None else open(file, 'w', encoding='utf-8')) as f:
            f.write(json.dumps(entries, indent=2, cls=DateTimeEncoder, ensure_ascii=False))


def import_scoreboard_entries(storage_manager, file):
    """ Import scoreboard entries from the given JSON file.
    """
    if file and file.startswith('s3:'):
        endpoint, bucket, key = file[3:].rsplit('/', 2)
        s3_client = boto3.client('s3', endpoint_url=endpoint)
        response = s3_client.get_object(Bucket=bucket, Key=key)
        if response.get('ContentEncoding') == 'gzip':
            body = gzip.decompress(response['Body'].read())
        else:
            body = response['Body'].read()
        #print(body)
        entries = json.loads(body)
    else:
        with open(file, 'r', encoding='utf-8') as f:
            entries = json.load(f)
    for entry in entries:
        entry['ts'] = datetime.fromisoformat(entry['ts'])
        storage_manager.put_scorecard(entry)


def export_archived_reports(storage_manager, export_dir, result_archive_ttl):
    """ Export all archived reports to the given directory.
    """
    with tracer.start_as_current_span("storage.export_archived_reports") as span:
        export_storage_manager = None
        if not storage_manager or not storage_manager.can_archive():
            print("Archiving is not enabled in this deployment.", file=sys.stderr)
            return False
        if os.path.exists(export_dir):
            print(f"Exporting archived reports to {export_dir}: ", file=sys.stderr, end='')
            export_storage_manager = LocalStorageManager(result_archive_ttl=result_archive_ttl, archive_dir=export_dir)
        elif export_dir.startswith('s3:'):
            endpoint, bucket = export_dir[3:].rsplit('/', 1)
            print(f"Exporting archived reports to S3 endpoint {endpoint} bucket {bucket}: ", file=sys.stderr, end='')
            export_storage_manager = ValkeyS3HybridStorageManager(0, result_archive_ttl=result_archive_ttl, valkey_url='valkey://localhost:9', s3_endpoint=endpoint, s3_bucket=bucket)
        else:
            print(f"Export directory {export_dir} does not exist - aborting.", file=sys.stderr)
            return False
        report_ids = storage_manager.list_archived_reports()
        if not report_ids or len(report_ids) == 0:
            print("No archived reports found.", file=sys.stderr)
            return True
        span.set_attribute("storage.report_count", len(report_ids))
        exported, errors = 0, 0
        for report_id in report_ids:
            report = storage_manager.retrieve_result(report_id)
            if not report:
                print(f"WARNING: could not retrieve report {report_id} from archive", file=sys.stderr)
                errors += 1
                continue
            archived = export_storage_manager.archive_result(report_id, report)
            if not archived:
                print(f"\nWARNING: could not export report {report_id}", file=sys.stderr)
                errors += 1
            else:
                print(".", file=sys.stderr, end='', flush=True)
                exported += 1
        span.set_attributes({"storage.exported": exported, "storage.errors": errors})
        if errors:
            span.set_status(Status(StatusCode.ERROR, f"{errors} reports failed to export"))
        print(" export completed.", file=sys.stderr)
        return True


def import_archived_reports(storage_manager, import_dir, result_archive_ttl):
    """ Import all archived reports from the given directory.
    """
    with tracer.start_as_current_span("storage.import_archived_reports") as span:
        import_storage_manager = None
        if not storage_manager or not storage_manager.can_archive():
            print("Archiving is not enabled in this deployment.", file=sys.stderr)
            return False
        if os.path.exists(import_dir):
            print(f"Importing archived reports from {import_dir}: ", file=sys.stderr, end='')
            import_storage_manager = LocalStorageManager(result_archive_ttl=result_archive_ttl, archive_dir=import_dir)
        elif import_dir.startswith('s3:'):
            endpoint, bucket = import_dir[3:].rsplit('/', 1)
            print(f"Importing archived reports from S3 endpoint {endpoint} bucket {bucket}: ", file=sys.stderr, end='')
            import_storage_manager = ValkeyS3HybridStorageManager(0, result_archive_ttl=result_archive_ttl, valkey_url='valkey://localhost:9', s3_endpoint=endpoint, s3_bucket=bucket)
        else:
            print(f"Import directory {import_dir} does not exist - aborting.", file=sys.stderr)
            return False
        report_ids = import_storage_manager.list_archived_reports()
        if not report_ids or len(report_ids) == 0:
            print("No archived reports found in import directory.", file=sys.stderr)
            return True
        span.set_attribute("storage.report_count", len(report_ids))
        imported, errors = 0, 0
        for report_id in report_ids:
            report = import_storage_manager.retrieve_result(report_id)
            if not report:
                print(f"WARNING: could not retrieve report {report_id} from import archive", file=sys.stderr)
                errors += 1
                continue
            archived = storage_manager.archive_result(report_id, report)
            if not archived:
                print(f"\nWARNING: could not import report {report_id}", file=sys.stderr)
                errors += 1
            else:
                print(".", file=sys.stderr, end='', flush=True)
                imported += 1
        span.set_attributes({"storage.imported": imported, "storage.errors": errors})
        if errors:
            span.set_status(Status(StatusCode.ERROR, f"{errors} reports failed to import"))
        print(" import completed.", file=sys.stderr)
        return True