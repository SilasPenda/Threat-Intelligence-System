from rdflib import Graph, Literal, Namespace, RDF, URIRef
from rdflib.namespace import FOAF, XSD, OWL, RDFS
from typing import List, Dict, Any

class ThreatGraphBuilder:
    def __init__(self):
        self.g = Graph()
        self.TG = Namespace("http://umanitek.ai/threat#")
        self.g.bind("tg", self.TG)
        self.g.bind("foaf", FOAF)
        self.g.bind("owl", OWL)
        self.g.bind("rdfs", RDFS)
        self.build_ontology()

    def build_ontology(self):
        """Defines the Threat Intelligence ontology schema."""
        self.g.add((self.TG.SocialMediaAccount, RDF.type, OWL.Class))
        self.g.add((self.TG.Post, RDF.type, OWL.Class))
        self.g.add((self.TG.ThreatCategory, RDF.type, OWL.Class))

        # Core Object Relationships
        self.g.add((self.TG.authored, RDF.type, OWL.ObjectProperty))
        self.g.add((self.TG.hasAuthor, RDF.type, OWL.ObjectProperty))

        # Make threatCategory an ObjectProperty rather than a DatatypeProperty
        self.g.add((self.TG.threatCategory, RDF.type, OWL.ObjectProperty))
        self.g.add((self.TG.threatCategory, RDFS.domain, self.TG.Post))
        self.g.add((self.TG.threatCategory, RDFS.range, self.TG.ThreatCategory))

        datatype_properties = {
            "platform": XSD.string,
            "followerCount": XSD.integer,
            "isImpersonator": XSD.boolean,
            "text": XSD.string,
            "riskScore": XSD.float,
            "explanation": XSD.string,
            "interactions": XSD.integer
        }

        for prop, datatype in datatype_properties.items():
            self.g.add((self.TG[prop], RDF.type, OWL.DatatypeProperty))
            self.g.add((self.TG[prop], RDFS.range, datatype))

    def build_graph(self, enriched_data: List[Dict[str, Any]]) -> Graph:
        """Maps flat enriched data structures into multi-tag Semantic Web Triples."""
        for item in enriched_data:
            account_uri = URIRef(self.TG[f"account_{item['author_id']}"])
            post_uri = URIRef(self.TG[f"post_{item['post_id']}"])
            
            # --- Account Node ---
            self.g.add((account_uri, RDF.type, self.TG.SocialMediaAccount))
            self.g.add((account_uri, FOAF.accountName, Literal(item['username'])))
            self.g.add((account_uri, self.TG.platform, Literal(item['platform'])))
            self.g.add((account_uri, self.TG.followerCount, Literal(item['follower_count'], datatype=XSD.integer)))
            self.g.add((account_uri, self.TG.isImpersonator, Literal(item['is_impersonator'], datatype=XSD.boolean)))
            
            # --- Post Node ---
            self.g.add((post_uri, RDF.type, self.TG.Post))
            self.g.add((post_uri, self.TG.text, Literal(item['text'])))
            self.g.add((post_uri, self.TG.riskScore, Literal(item['risk_score'], datatype=XSD.float)))
            
            # Map every list element to an independent node relation
            categories_list = item.get('categories', ['Harmless'])
            for category_name in categories_list:
                clean_cat = category_name.replace(" ", "")
                category_uri = URIRef(self.TG[f"Category_{clean_cat}"])
                
                self.g.add((category_uri, RDF.type, self.TG.ThreatCategory))
                self.g.add((post_uri, self.TG.threatCategory, category_uri))
            
            self.g.add((post_uri, self.TG.explanation, Literal(item['reasoning'])))
            self.g.add((post_uri, self.TG.interactions, Literal(item['interactions'], datatype=XSD.integer)))
            
            # --- Edges ---
            self.g.add((account_uri, self.TG.authored, post_uri))
            self.g.add((post_uri, self.TG.hasAuthor, account_uri))
            
        return self.g

    def serialize(self, output_path: str):
        self.g.serialize(destination=output_path, format="turtle")