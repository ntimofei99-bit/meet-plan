(() => {
    const root = document.getElementById('chat-root');
    if (!root) return;

    const respId = root.dataset.respId;
    const currentUserId = Number(root.dataset.userId);
    const csrfMeta = document.querySelector('meta[name="csrf-token"]');
    const csrfToken = csrfMeta ? csrfMeta.getAttribute('content') : '';

    const box = document.getElementById('messages');
    const form = document.getElementById('send-form');
    const input = document.getElementById('content');
    const toast = document.getElementById('toast');

    const renderedIds = new Set();
    let lastMessageId = 0;
    let pollTimer = null;
    let isFetching = false;

    function formatLocalTime(isoStr, fallback) {
        if (!isoStr) return fallback || '';
        const dt = new Date(isoStr);
        if (Number.isNaN(dt.getTime())) return fallback || '';
        return dt.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    }

    // Initialize existing server-rendered messages
    box.querySelectorAll('.msg-row[data-msg-id]').forEach((row) => {
        const id = Number(row.dataset.msgId);
        if (id) {
            renderedIds.add(id);
            if (id > lastMessageId) lastMessageId = id;
        }
        const timeEl = row.querySelector('small[data-utc]');
        if (timeEl) {
            timeEl.textContent = formatLocalTime(timeEl.dataset.utc, timeEl.textContent);
        }
    });
    box.scrollTop = box.scrollHeight;

    function showToast(text) {
        if (!toast) return;
        toast.textContent = text;
        toast.className = 'toast error';
        toast.style.display = 'block';
        clearTimeout(showToast._timer);
        showToast._timer = setTimeout(() => {
            toast.style.display = 'none';
        }, 3000);
    }

    function isNearBottom() {
        return box.scrollHeight - box.scrollTop - box.clientHeight < 90;
    }

    function createMessageNode(m) {
        const mine = Number(m.sender_id) === currentUserId;
        const row = document.createElement('div');
        row.className = mine ? 'msg-row mine' : 'msg-row';
        row.dataset.msgId = String(m.id);

        const avatar = document.createElement('span');
        avatar.className = 'avatar';
        if (m.avatar_url) {
            const img = document.createElement('img');
            img.src = m.avatar_url;
            img.alt = m.sender || '';
            avatar.appendChild(img);
        } else {
            avatar.textContent = (m.sender || '??').slice(0, 2).toUpperCase();
        }

        const bubble = document.createElement('div');
        bubble.className = 'msg-bubble';

        const author = document.createElement('span');
        author.className = 'msg-author';
        author.textContent = m.sender || '';

        const textNode = document.createTextNode(m.content || '');

        const timeEl = document.createElement('small');
        timeEl.textContent = formatLocalTime(m.created_at_iso, m.time);

        bubble.appendChild(author);
        bubble.appendChild(textNode);
        bubble.appendChild(timeEl);

        row.appendChild(avatar);
        row.appendChild(bubble);
        return row;
    }

    function appendMessages(msgs, forceScroll = false) {
        if (!Array.isArray(msgs) || msgs.length === 0) return;
        const shouldScroll = forceScroll || isNearBottom();
        const frag = document.createDocumentFragment();
        let added = false;

        for (const m of msgs) {
            const id = Number(m.id);
            if (!id || renderedIds.has(id)) continue;
            renderedIds.add(id);
            if (id > lastMessageId) lastMessageId = id;
            frag.appendChild(createMessageNode(m));
            added = true;
        }

        if (added) {
            box.appendChild(frag);
            if (shouldScroll) {
                box.scrollTop = box.scrollHeight;
            }
        }
    }

    async function refreshMessages() {
        if (isFetching || document.hidden) return;
        isFetching = true;
        try {
            const res = await fetch(`/chat/${respId}/messages?after_id=${lastMessageId}`);
            if (!res.ok) return;
            const msgs = await res.json();
            appendMessages(msgs, false);
        } catch (_err) {
            // Silent retry on next poll tick
        } finally {
            isFetching = false;
        }
    }

    function startPolling() {
        stopPolling();
        pollTimer = setInterval(refreshMessages, 5000);
    }

    function stopPolling() {
        if (pollTimer) {
            clearInterval(pollTimer);
            pollTimer = null;
        }
    }

    document.addEventListener('visibilitychange', () => {
        if (document.hidden) {
            stopPolling();
        } else {
            refreshMessages();
            startPolling();
        }
    });

    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        const content = input.value.trim();
        if (!content) return;

        const submitBtn = form.querySelector('button[type="submit"]');
        if (submitBtn) submitBtn.disabled = true;

        try {
            const res = await fetch(`/chat/${respId}/send`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/x-www-form-urlencoded',
                    'X-CSRFToken': csrfToken,
                },
                body: 'content=' + encodeURIComponent(content),
            });

            let data = {};
            try {
                data = await res.json();
            } catch (_jsonErr) {
                data = {};
            }

            if (res.ok && data.ok) {
                input.value = '';
                appendMessages([data], true);
            } else {
                showToast(data.error || 'Ошибка отправки сообщения');
            }
        } catch (_err) {
            showToast('Нет соединения с сервером');
        } finally {
            if (submitBtn) submitBtn.disabled = false;
            input.focus();
        }
    });

    startPolling();
})();
