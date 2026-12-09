# 共享板

一个不用账号的共享记事板。持有密钥的人进入同一块板，可以新增、命名、删除多个文字版面，修改文字，上传和删除附件。

## 运行

需要 Python 3.9 或更新版本，只用标准库。

```bash
mkdir -p /var/lib/shareboard/files
printf '%s\n' '替换成你自己的密钥' > /var/lib/shareboard/access.key
chmod 600 /var/lib/shareboard/access.key
SHAREBOARD_ROOT=/var/lib/shareboard python3 app.py
```

`access.key` 每行一把密钥，只在还没有 `access.json` 时用来导入。导入后的记录在 `access.json`。其中一把可以标成管理员。管理员能增加密钥、查看打码后的状态，并把密钥设为失效，但不能删除密钥。只剩最后一位有效管理员时，不能把自己设为失效。管理员也可以让服务器生成一把 24 位的随机密钥。生成时会避开已有密钥，包括已经失效的。完整密钥只在生成时显示一次，列表里仍然打码。

浏览器打开 `http://127.0.0.1:8787/`，输入密钥。登录后会留下一个 30 天的会话。页面上的「退出」会作废这次登录。

## 数据不要放进仓库

下面这些是运行时生成的，包含正文、附件、密钥、登录会话和封禁记录，不要提交：

- `access.key`
- `access.json`
- `auth.secret`
- `sessions.json`
- `state.json`
- `files/`
- `auth.log`
- `banlist.txt`
- `fail2ban-banned.txt`

修改历史里只保存打码后的密钥，例如 `abc***xyz`，不保存完整密钥。删除文字版面时，该版面的文字和修改历史一起删除。

## 输错封禁

同一个 IP 在 10 分钟内连续输错 3 次会被永久拒绝。中途有一次输对，失败计数清零。

`examples/` 里有 nginx、systemd 和 fail2ban 的示例。示例不包含真实地址、密钥或封禁名单。
