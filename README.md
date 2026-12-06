# Avaia Med

A hospital management system built with Flask and SQLite: patients, doctors,
appointments, billing, search, and staff accounts with admin and staff roles.

## Run it

```bash
pip install -r requirements.txt
python app.py
```

Open the address it prints. On the first run, the app asks you to create the
admin account.

## Settings (environment variables, all optional)

| Name | What it does |
| --- | --- |
| `SECRET_KEY` | Signs login sessions. If missing, a random key is created and saved in `.secret_key`. |
| `ALLOW_SIGNUP` | Set to `0` to close public signup. |
| `COOKIE_SECURE` | Set to `1` once the site is served over HTTPS. |
| `FLASK_DEBUG` | Set to `1` for debug mode while developing. Never in production. |

## Notes

- Use made-up patient data only. This is a learning project, not a certified
  medical record system.
- `hospital.db` and `.secret_key` are created on first run and are not stored in Git.

## Author

Idrees