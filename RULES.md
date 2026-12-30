# RULES (NO RULES)

1. Semua aksi lewat PermissionEngine, default allow.
2. Scope default longgar; `--strict` untuk mengunci.
3. Tiap aksi masuk audit log dan bisa dilacak ke evidence.
4. AI tidak boleh mengarang bukti; klaim tanpa evidence = low.
5. Fallback model wajib ada minimal dua entri untuk operasi panjang.
6. API key tidak pernah dicetak penuh.
7. Stop condition: max_requests, max_rounds, max_shell.
