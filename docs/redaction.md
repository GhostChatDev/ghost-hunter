# Secret removal

It runs before anything is saved and again before a report is printed. The order is: remove hidden and control
characters, remove secrets, then escape Markdown.

Replaced with `[REDACTED]`:

- private key blocks (also when the end is missing)
- user name and password in a URL
- `Authorization` and `Cookie` / `Set-Cookie` lines, and `Bearer` tokens
- tokens that start like those of GitHub, GitLab, npm, Hugging Face, AWS, Slack, Google, Stripe, and `sk-` keys
- JSON Web Tokens
- values after a name with `password`, `secret`, `token`, `api_key`, `private_key`, `credential` and similar in it, such as
  `DB_PASSWORD=...` or `"client_secret": "..."`
- email addresses

**It is best effort.** It does not know a password in a normal sentence, a secret with an unusual name, names, phone
numbers or customer data. It can also hide harmless text. Read evidence before you import it and a report before you
share it.

Evidence is stored only in its cleaned form. The saved SHA-256 is of the cleaned text, because a digest of the original
could be used to test guesses of a short secret.
