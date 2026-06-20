import csv
import json
import io
import urllib.request
from datetime import datetime, timezone
from models import db, Indicator, ThreatFeed
from services.elasticsearch_service import ElasticsearchService
import re

class FeedService:
    @staticmethod
    def validate_indicator(ioc_type, value):
        """
        Simple validation of indicators based on their type.
        """
        v = value.strip()
        if not v:
            return False
            
        if ioc_type in ["IPv4", "IP Address"]:
            # Basic IPv4 regex
            return bool(re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", v))
        elif ioc_type == "Email":
            return bool(re.match(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$", v))
        elif ioc_type in ["Domain", "URL"]:
            # Non-empty with dot
            return "." in v
        return len(v) > 1

    @classmethod
    def import_indicators(cls, feed_name, data_list, creator="system"):
        """
        Deduplicates, validates, inserts, and indexes a list of indicators.
        """
        imported_count = 0
        new_indicators = []
        
        for item in data_list:
            value = item.get("value", "").strip()
            ioc_type = item.get("type", "Domain").strip()
            
            if not cls.validate_indicator(ioc_type, value):
                continue
                
            severity = item.get("severity", "Medium")
            confidence = int(item.get("confidence", 50))
            source = item.get("source", feed_name)
            description = item.get("description", "Threat Feed Import")
            tags = item.get("tags", "")

            # Check for existing indicator (deduplication)
            existing = Indicator.query.filter_by(value=value).first()
            if existing:
                existing.last_seen = datetime.now(timezone.utc).replace(tzinfo=None)
                existing.confidence = max(existing.confidence, confidence)
                existing.updated_at = datetime.now(timezone.utc).replace(tzinfo=None)
            else:
                ind = Indicator(
                    value=value,
                    type=ioc_type,
                    severity=severity,
                    confidence=confidence,
                    source=source,
                    description=description,
                    tags=tags,
                    created_by=creator,
                    first_seen=datetime.now(timezone.utc).replace(tzinfo=None),
                    last_seen=datetime.now(timezone.utc).replace(tzinfo=None)
                )
                db.session.add(ind)
                new_indicators.append(ind)
                imported_count += 1

        db.session.commit()

        # Update Elasticsearch Index
        if new_indicators:
            ElasticsearchService.bulk_index_indicators(new_indicators)

        return imported_count

    @classmethod
    def import_from_json(cls, feed_name, json_content, creator="system"):
        """
        Imports indicators from a JSON list.
        Expects format: [{"value": "...", "type": "...", "severity": "...", "confidence": 80, "tags": "..."}]
        """
        try:
            data = json.loads(json_content)
            if not isinstance(data, list):
                raise ValueError("JSON data must be a list of indicators")
            return cls.import_indicators(feed_name, data, creator)
        except Exception as e:
            print(f"[FEED IMPORT ERROR] JSON import failed: {e}")
            raise e

    @classmethod
    def import_from_csv(cls, feed_name, csv_content, creator="system"):
        """
        Imports indicators from a CSV string.
        Expects header fields: value, type, severity, confidence, tags, description
        """
        try:
            f = io.StringIO(csv_content.strip())
            reader = csv.DictReader(f)
            data = []
            for row in reader:
                if "value" in row:
                    data.append({
                        "value": row["value"],
                        "type": row.get("type", "Domain"),
                        "severity": row.get("severity", "Medium"),
                        "confidence": row.get("confidence", 50),
                        "tags": row.get("tags", ""),
                        "description": row.get("description", "CSV Import")
                    })
            return cls.import_indicators(feed_name, data, creator)
        except Exception as e:
            print(f"[FEED IMPORT ERROR] CSV import failed: {e}")
            raise e

    @classmethod
    def import_from_url(cls, feed_name, url, creator="system"):
        """
        Fetches and ingests a remote threat feed JSON REST URL.
        """
        try:
            req = urllib.request.Request(
                url,
                headers={'User-Agent': 'SOCMINT Threat Feed Agent'}
            )
            with urllib.request.urlopen(req, timeout=10) as response:
                content = response.read().decode('utf-8')
                
            # Log Feed config status
            feed = ThreatFeed.query.filter_by(feed_url=url).first()
            if not feed:
                feed = ThreatFeed(feed_name=feed_name, feed_url=url, feed_type="API")
                db.session.add(feed)
                
            count = cls.import_from_json(feed_name, content, creator)
            
            feed.status = "Active"
            feed.last_synchronized = datetime.now(timezone.utc).replace(tzinfo=None)
            feed.count_imported += count
            db.session.commit()
            
            return count
        except Exception as e:
            feed = ThreatFeed.query.filter_by(feed_url=url).first()
            if feed:
                feed.status = "Failed"
                db.session.commit()
            print(f"[FEED IMPORT ERROR] URL fetch failed from {url}: {e}")
            raise e
