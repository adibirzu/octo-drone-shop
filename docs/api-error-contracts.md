# API error contracts

Cart and order validation failures use the FastAPI JSON shape `{"detail": "message"}` with HTTP 400, 404, or 409 as appropriate. An inaccessible order returns 404. Clients that previously treated these error objects as HTTP 200 must handle the corresponding error status.

CRM sync endpoints return HTTP 400 for malformed numeric inputs and HTTP 502 when the sync fails. Customer enrichment and ticket recommendation return 503 when CRM is not configured and 502 for an upstream failure. Errors do not include exception text. Successful response shapes remain unchanged.
