# Contributing to FADI

Thanks for wanting to contribute to FADI — Full Attack & Defense Interface.

## Adding a Module

1. Copy `modules/MODULE_TEMPLATE.py` into the right category folder
2. Rename it (e.g. `modules/recon/my_scanner.py`)
3. Update class attributes: `name`, `description`, `category`, `tags`, `dependencies`
4. Implement `run(self, target=None, session=None)`
5. Test on Termux and/or Kali
6. Submit a pull request

## Rules

- Inherit from `core.base_module.BaseModule`
- Class must be named `FADIModule`
- `run()` must return a string or `None`
- Authorized security research only
- Handle `ImportError` gracefully
- Handle timeouts — don't crash the framework

## Commit Style

```
feat: add [module] to [category]
fix: [what] in [module]
core: improve [engine/session/tui]
docs: update README
```

FADI is for authorized security research, CTF, and educational use only.
