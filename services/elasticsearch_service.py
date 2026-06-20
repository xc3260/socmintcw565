import os
from elasticsearch import Elasticsearch
from sqlalchemy import or_
from models import db, Indicator

class ElasticsearchService:
    _client = None
    _enabled = None

    @classmethod
    def get_client(cls):
        """
        Initializes and returns the Elasticsearch client if reachable.
        """
        if cls._enabled is False:
            return None

        if cls._client is not None:
            return cls._client

        es_url = os.environ.get("ELASTICSEARCH_URL", "http://localhost:9200")
        try:
            # Short timeout to avoid blocking thread on init if offline
            client = Elasticsearch(es_url, request_timeout=2.0)
            if client.ping():
                cls._client = client
                cls._enabled = True
                cls.create_index()
                return cls._client
            else:
                cls._enabled = False
        except Exception:
            cls._enabled = False
        
        return None

    @classmethod
    def is_enabled(cls):
        return cls.get_client() is not None

    @classmethod
    def create_index(cls):
        """
        Creates the indicators index with proper analyzer mappings if it doesn't exist.
        """
        client = cls.get_client()
        if not client:
            return False

        index_name = "indicators"
        try:
            if not client.indices.exists(index=index_name):
                mappings = {
                    "mappings": {
                        "properties": {
                            "value": {
                                "type": "text",
                                "fields": {
                                    "keyword": {"type": "keyword", "ignore_above": 256}
                                }
                            },
                            "type": {"type": "keyword"},
                            "severity": {"type": "keyword"},
                            "confidence": {"type": "integer"},
                            "source": {"type": "keyword"},
                            "description": {"type": "text"},
                            "tags": {"type": "text", "analyzer": "comma_analyzer"},
                            "created_by": {"type": "keyword"},
                            "case_id": {"type": "integer"},
                            "created_at": {"type": "date"},
                            "updated_at": {"type": "date"}
                        }
                    },
                    "settings": {
                        "analysis": {
                            "analyzer": {
                                "comma_analyzer": {
                                    "type": "pattern",
                                    "pattern": "\\s*,\\s*"
                                }
                            }
                        }
                    }
                }
                client.indices.create(index=index_name, body=mappings)
                return True
        except Exception as e:
            print(f"[ELASTICSEARCH ERROR] Failed to create index: {e}")
        return False

    @classmethod
    def index_indicator(cls, indicator):
        """
        Indexes a single Indicator model object in Elasticsearch.
        """
        client = cls.get_client()
        if not client:
            return False

        try:
            body = {
                "value": indicator.value,
                "type": indicator.type,
                "severity": indicator.severity,
                "confidence": indicator.confidence,
                "source": indicator.source,
                "description": indicator.description,
                "tags": indicator.tags,
                "created_by": indicator.created_by,
                "case_id": indicator.case_id,
                "created_at": indicator.created_at.isoformat() if indicator.created_at else None,
                "updated_at": indicator.updated_at.isoformat() if indicator.updated_at else None
            }
            client.index(index="indicators", id=str(indicator.id), body=body)
            return True
        except Exception as e:
            print(f"[ELASTICSEARCH ERROR] Indexing failed for Indicator {indicator.id}: {e}")
        return False

    @classmethod
    def bulk_index_indicators(cls, indicators):
        """
        Indexes a list of Indicator model objects.
        """
        client = cls.get_client()
        if not client:
            return False

        try:
            body = []
            for ind in indicators:
                body.append({"index": {"_index": "indicators", "_id": str(ind.id)}})
                body.append({
                    "value": ind.value,
                    "type": ind.type,
                    "severity": ind.severity,
                    "confidence": ind.confidence,
                    "source": ind.source,
                    "description": ind.description,
                    "tags": ind.tags,
                    "created_by": ind.created_by,
                    "case_id": ind.case_id,
                    "created_at": ind.created_at.isoformat() if ind.created_at else None,
                    "updated_at": ind.updated_at.isoformat() if ind.updated_at else None
                })
            if body:
                client.bulk(body=body)
                return True
        except Exception as e:
            print(f"[ELASTICSEARCH ERROR] Bulk indexing failed: {e}")
        return False

    @classmethod
    def delete_indicator(cls, indicator_id):
        """
        Deletes an Indicator from the Elasticsearch index.
        """
        client = cls.get_client()
        if not client:
            return False

        try:
            if client.exists(index="indicators", id=str(indicator_id)):
                client.delete(index="indicators", id=str(indicator_id))
                return True
        except Exception as e:
            print(f"[ELASTICSEARCH ERROR] Delete failed for ID {indicator_id}: {e}")
        return False

    @classmethod
    def search_indicators(cls, query_str, filters=None, sort_field=None, sort_order="desc", page=1, per_page=10):
        """
        Searches indicators using Elasticsearch fuzzy query.
        Falls back automatically to SQLAlchemy database search if Elasticsearch is offline.
        """
        client = cls.get_client()
        if client:
            try:
                # Build Elasticsearch search query
                must_queries = []
                if query_str and query_str.strip():
                    must_queries.append({
                        "multi_match": {
                            "query": query_str,
                            "fields": ["value^3", "description", "tags"],
                            "fuzziness": "AUTO"
                        }
                    })
                else:
                    must_queries.append({"match_all": {}})

                filter_queries = []
                if filters:
                    for key, val in filters.items():
                        if val:
                            filter_queries.append({"term": {key: val}})

                es_query = {
                    "query": {
                        "bool": {
                            "must": must_queries,
                            "filter": filter_queries
                        }
                    },
                    "from": (page - 1) * per_page,
                    "size": per_page,
                    "highlight": {
                        "fields": {
                            "value": {},
                            "description": {}
                        }
                    }
                }

                if sort_field:
                    # Map created_at to correct types
                    field_name = sort_field
                    if sort_field == "value":
                        field_name = "value.keyword"
                    es_query["sort"] = [{field_name: {"order": sort_order}}]

                response = client.search(index="indicators", body=es_query)
                hits = response["hits"]["hits"]
                total = response["hits"]["total"]["value"] if isinstance(response["hits"]["total"], dict) else response["hits"]["total"]

                results = []
                for hit in hits:
                    source = hit["_source"]
                    highlight = hit.get("highlight", {})
                    results.append({
                        "id": int(hit["_id"]),
                        "value": source["value"],
                        "type": source["type"],
                        "severity": source["severity"],
                        "confidence": source["confidence"],
                        "source": source["source"],
                        "description": source["description"],
                        "tags": source["tags"],
                        "created_by": source["created_by"],
                        "case_id": source.get("case_id"),
                        "created_at": source["created_at"],
                        "highlight": highlight
                    })

                return results, total, True
            except Exception as e:
                print(f"[ELASTICSEARCH FALLBACK LOG] Search error, invoking database fallback: {e}")

        # --- SQLAlchemy ORM Fallback Database Search ---
        query = Indicator.query

        if query_str and query_str.strip():
            wildcard = f"%{query_str}%"
            query = query.filter(or_(
                Indicator.value.ilike(wildcard),
                Indicator.description.ilike(wildcard),
                Indicator.tags.ilike(wildcard)
            ))

        if filters:
            for key, val in filters.items():
                if val:
                    query = query.filter(getattr(Indicator, key) == val)

        # Apply sorting
        if sort_field and hasattr(Indicator, sort_field):
            col = getattr(Indicator, sort_field)
            if sort_order == "desc":
                query = query.order_by(col.desc())
            else:
                query = query.order_by(col.asc())
        else:
            query = query.order_by(Indicator.created_at.desc())

        # Pagination
        paginated = query.paginate(page=page, per_page=per_page, error_out=False)
        
        results = []
        for item in paginated.items:
            results.append({
                "id": item.id,
                "value": item.value,
                "type": item.type,
                "severity": item.severity,
                "confidence": item.confidence,
                "source": item.source,
                "description": item.description,
                "tags": item.tags,
                "created_by": item.created_by,
                "case_id": item.case_id,
                "created_at": item.created_at.isoformat() if item.created_at else None,
                "highlight": {}
            })

        return results, paginated.total, False
