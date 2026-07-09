from rdflib import Namespace


TI = Namespace(
"http://umanitek.ai/threat/"
)


PERSON = TI.Person
ACCOUNT = TI.Account
POST = TI.Post
FINDING = TI.Finding


HAS_RISK = TI.hasRisk
CREATED = TI.created
MENTIONS = TI.mentions
HAS_REASON = TI.hasReason