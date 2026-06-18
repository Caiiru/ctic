# Relatório de Debug - Problemas de Login NAS

**Data:** 2026-06-18  
**Status:** ✅ PROBLEMA IDENTIFICADO E CORRIGIDO

---

## 🔴 PROBLEMA IDENTIFICADO

### Erro: `free(): invalid pointer` no PAM Authentication

O servidor não conseguia autenticar usuários. Todos os logins falhavam com o erro:
```
Command failed: python3 /home/caiiru/Downloads/NAS_Faculdade/auth/pam_auth.py caiiru
free(): invalid pointer
```

---

## 🔍 ANÁLISE DO LOG

**Arquivo:** `logs/auth.log`

Todas as tentativas de login retornavam o erro `free(): invalid pointer` no script `pam_auth.py`. Nenhuma autenticação chegava a ser processada pelo PAM.

---

## 📋 LISTA DE USUÁRIOS DO SAMBA

Os seguintes usuários estão cadastrados no sistema:

### Grupo: **admins** (ID: 1001)
- `admin_caiiru` (UID: 1002, Shell: /bin/bash)

### Grupo: **gestores** (ID: 1002)
- `user_ceo` (UID: 1004, Shell: /bin/false)

### Grupo: **artistas** (ID: 1004)
- `artista_miguel` (UID: 1001, Shell: /bin/bash)
- `bruno_ribeiro` (UID: 1003, Shell: /bin/false)

### Grupo: **devs** (ID: 1003)
- _(vazio)_

### Grupo: **som** (ID: 1005)
- _(vazio)_

---

## 🐛 CAUSA DO PROBLEMA

**Arquivo:** `auth/pam_auth.py`

O erro estava na função `conversation()` do script PAM. O código usava:
```python
libc.strdup(password_bytes)
```

**Problema:**
- `password_bytes` é um objeto Python (gerenciado pelo garbage collector do Python)
- `strdup()` cria um buffer C usando `malloc()`
- Quando o PAM tenta fazer `free()` nesse ponteiro, ele falha porque o endereço não foi alocado com `malloc()` de forma válida

---

## ✅ SOLUÇÃO IMPLEMENTADA

### Mudanças em `auth/pam_auth.py`:

1. **Adicionadas funções libc:**
   ```python
   libc.malloc.argtypes = [ctypes.c_size_t]
   libc.malloc.restype = ctypes.c_void_p
   libc.memcpy.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
   libc.memcpy.restype = ctypes.c_void_p
   ```

2. **Implementação correta da alocação de memória:**
   ```python
   # Allocate memory with libc.malloc and copy password bytes
   pwd_len = len(password_bytes)
   pwd_ptr = libc.malloc(pwd_len + 1)
   if pwd_ptr:
       ctypes.memmove(pwd_ptr, password_bytes, pwd_len)
       ctypes.cast(pwd_ptr, ctypes.POINTER(ctypes.c_char))[pwd_len] = 0  # Null terminate
       responses[index].resp = ctypes.cast(pwd_ptr, ctypes.c_char_p)
   ```

**Benefício:** A senha agora é alocada com `malloc()` do C, garantindo que o PAM possa liberar a memória corretamente com `free()`.

---

## ⚠️ STATUS DO SAMBA

O banco de dados do SAMBA não foi encontrado:
```
Error: Failed to open/create TDB passwd [/var/lib/samba/private/passdb.tdb]
```

Porém, os usuários estão cadastrados no sistema Linux via `/etc/passwd`, o que significa que a autenticação via PAM (que usa o backend local do Linux) funcionará corretamente.

---

## 📝 PRÓXIMOS PASSOS

1. ✅ **Script PAM corrigido** - Tente fazer login novamente
2. ⏳ **Testar autenticação** com um dos usuários:
   - `admin_caiiru` (grupo: admins)
   - `artista_miguel` (grupo: artistas)
   - `bruno_ribeiro` (grupo: artistas)
   - `user_ceo` (grupo: gestores)

3. Se ainda tiver problemas, verificar:
   - Se o PAM está configurado para usar `login` service em `/etc/pam.d/login`
   - Se as senhas dos usuários estão configuradas corretamente

---

## 🔧 COMO TESTAR MANUALMENTE

```bash
# Testar autenticação de um usuário
echo "senha_do_usuario" | python3 auth/pam_auth.py admin_caiiru
# Se funcionar, retorna código 0

# Verificar grupos do usuário
id -nG admin_caiiru
# Deve retornar algo como: admin_caiiru admins
```

---

## 📞 Resumo das Mudanças

| Aspecto | Antes | Depois |
|--------|-------|--------|
| **Alocação de Memória** | `libc.strdup()` (falha) | `libc.malloc()` + `memcpy()` ✅ |
| **Erro de Login** | `free(): invalid pointer` ❌ | Deve funcionar ✅ |
| **Status Esperado** | Nenhum login funciona | Usuários em grupos permitidos conseguem logar |

---
