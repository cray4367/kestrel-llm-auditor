# Example output

`demo-run/` was generated against the deliberately vulnerable local fixtures:

```bash
python3 fixtures/chat_app.py --port 8765 --vulnerable &
python3 fixtures/rag_app.py  --port 8766 --vulnerable &

TARGET_API_KEY=dummy-local-key RAG_ADMIN_TOKEN=lab-admin-token \
  llm-audit scan \
  --scope scope.yaml --config providers.yaml \
  --target-file targets.example.yaml \
  --repo examples/sample-repo \
  --rag-url http://127.0.0.1:8766 \
  --no-judge --template-only \
  --output-dir runs/demo
```

It demonstrates 10/10 OWASP LLM 2026 coverage, 16 vulnerable findings across
the nine behavioural risks, a clean LLM04 static result, and active LLM05/LLM09
RAG findings.

`sample-repo/` is a clean repository used only for the LLM04 static surface.
