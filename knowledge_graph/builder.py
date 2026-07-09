import os
from rdflib import (
    Graph,
    URIRef,
    Literal
)
import pandas as pd

from rdflib.namespace import RDF

from .schema import *

from dotenv import load_dotenv

load_dotenv()



class GraphBuilder:
    def __init__(self):
        self.graph = Graph()
        self.df = os.getenv("DATA_PATH", "data/social_data.csv")

    def add_post(self, post_id, author_id, text):
        post = URIRef(f"{TI}{post_id}")
        account = URIRef(f"{TI}{author_id}")

        self.graph.add((account, RDF.type, ACCOUNT))
        self.graph.add((account, CREATED, post))
        self.graph.add((post, RDF.type, POST))
        self.graph.add((post, TI.text, Literal(text)))

    def add_finding(self, post_id, risk, reason):
        post = URIRef(f"{TI}{post_id}")
        finding = URIRef(f"{TI}finding_{post_id}")

        self.graph.add((finding, RDF.type, FINDING))
        self.graph.add((finding, HAS_RISK, Literal(risk)))
        self.graph.add((finding, HAS_REASON, Literal(reason)))
        self.graph.add((post, TI.hasFinding, finding))

    def build_graph(self):
        df = pd.read_csv(self.df)
        df.fillna("unknown", inplace=True)

        for _, row in df.iterrows():
            self.add_post(row.post_id, row.author_id, row.text)

        return self.graph

    def get_graph(self):
        return self.graph