import aiohttp
import json
import asyncio

class GraphQLAnalyzer:
    def __init__(self, reporter):
        self.reporter = reporter
        self.introspection_query = """
          query IntrospectionQuery {
            __schema {
              queryType { name }
              mutationType { name }
              subscriptionType { name }
              types {
                ...FullType
              }
              directives {
                name
                description
                locations
                args {
                  ...InputValue
                }
              }
            }
          }

          fragment FullType on __Type {
            kind
            name
            description
            fields(includeDeprecated: true) {
              name
              description
              args {
                ...InputValue
              }
              type {
                ...TypeRef
              }
              isDeprecated
              deprecationReason
            }
            inputFields {
              ...InputValue
            }
            interfaces {
              ...TypeRef
            }
            enumValues(includeDeprecated: true) {
              name
              description
              isDeprecated
              deprecationReason
            }
            possibleTypes {
              ...TypeRef
            }
          }

          fragment InputValue on __InputValue {
            name
            description
            type { ...TypeRef }
            defaultValue
          }

          fragment TypeRef on __Type {
            kind
            name
            ofType {
              kind
              name
              ofType {
                kind
                name
                ofType {
                  kind
                  name
                  ofType {
                    kind
                    name
                    ofType {
                      kind
                      name
                      ofType {
                        kind
                        name
                        ofType {
                          kind
                          name
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        """

    async def check_introspection(self, session, url):
        target_url = f"{url.rstrip('/')}/graphql"
        self.reporter.print_status(f"بررسی قابلیت Introspection در {target_url}...", "info")

        try:
            async with session.post(target_url, json={'query': self.introspection_query}, timeout=10) as response:
                if response.status == 200:
                    data = await response.json()
                    if 'data' in data and '__schema' in data['data']:
                        self.reporter.print_status("قابلیت Introspection فعال است!", "warning")
                        return data['data']['__schema']
                return None
        except:
            return None

    def analyze_schema(self, schema):
        sensitive_items = []
        sensitive_keywords = ['user', 'auth', 'login', 'password', 'email', 'admin', 'token', 'secret']

        if not schema:
            return sensitive_items

        types = schema.get('types', [])
        for t in types:
            kind = t.get('kind')
            name = t.get('name', '')

            # Look for Query and Mutation types
            if name in ['Query', 'Mutation'] or (schema.get('queryType') and name == schema['queryType'].get('name')) or (schema.get('mutationType') and name == schema['mutationType'].get('name')):
                fields = t.get('fields', [])
                for field in fields:
                    field_name = field.get('name', '').lower()
                    if any(key in field_name for key in sensitive_keywords):
                        sensitive_items.append({
                            "type": name,
                            "field": field.get('name'),
                            "description": field.get('description')
                        })

        return sensitive_items

    async def run(self, url):
        async with aiohttp.ClientSession() as session:
            schema = await self.check_introspection(session, url)
            if schema:
                sensitive_elements = self.analyze_schema(schema)
                for item in sensitive_elements:
                    self.reporter.print_status(f"مورد حساس در GraphQL یافت شد: [{item['type']}] {item['field']}", "warning")

                return {
                    "introspection_enabled": True,
                    "full_schema": schema, # This goes to JSON
                    "sensitive_elements": sensitive_elements # This goes to MD/Terminal
                }
            else:
                return {
                    "introspection_enabled": False,
                    "sensitive_elements": []
                }
