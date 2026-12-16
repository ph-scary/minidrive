// Faqat UI qulayliklari. Barcha ruxsat va parol tekshiruvlari serverda bajariladi.
document.addEventListener('DOMContentLoaded', () => {
    // Mobil qurilmada yon panelni ochish/yopish
    const sidebar = document.getElementById('sidebar');
    document.querySelector('[data-sidebar-toggle]')?.addEventListener('click', (e) => {
        e.stopPropagation();
        sidebar?.classList.toggle('open');
    });
    document.addEventListener('click', (e) => {
        if (sidebar?.classList.contains('open') && !sidebar.contains(e.target)) sidebar.classList.remove('open');
    });

    // Xabarlar: yopish tugmasi va muvaffaqiyatli xabarlarni avtomatik yashirish
    document.querySelectorAll('[data-toast]').forEach((toast) => {
        const close = () => toast.remove();
        toast.querySelector('[data-toast-close]')?.addEventListener('click', close);
        if (!toast.classList.contains('alert-error')) setTimeout(close, 7000);
    });

    // Xavfli amallarni tasdiqlash
    document.querySelectorAll('[data-confirm]').forEach((el) => {
        el.addEventListener('click', (e) => {
            if (!confirm(el.dataset.confirm)) e.preventDefault();
        });
    });

    // Rol tanlanganda formani avtomatik yuborish
    document.querySelectorAll('select[data-autosubmit]').forEach((sel) => {
        sel.addEventListener('change', () => sel.form.submit());
    });

    // Jadval qatorini bosganda sahifaga o'tish (havolalar va tugmalar bundan mustasno)
    document.querySelectorAll('tr[data-href]').forEach((row) => {
        row.addEventListener('click', (e) => {
            if (!e.target.closest('a, button, form, input, select')) location.href = row.dataset.href;
        });
    });

    // Fayl tanlash maydoni: nomini ko'rsatish va sudrab tashlash
    const drop = document.querySelector('.dropzone');
    const fileInput = drop?.querySelector('input[type=file]');
    const showName = () => {
        if (fileInput.files.length) {
            drop.querySelector('[data-dz-text]').textContent = fileInput.files[0].name;
            drop.classList.add('has-file');
        }
    };
    fileInput?.addEventListener('change', showName);
    ['dragenter', 'dragover'].forEach((ev) => drop?.addEventListener(ev, () => drop.classList.add('drag')));
    ['dragleave', 'drop'].forEach((ev) => drop?.addEventListener(ev, () => drop.classList.remove('drag')));
    drop?.addEventListener('drop', () => setTimeout(showName, 0));

    // Nusxa olish
    const copy = async (btn, value) => {
        try {
            await navigator.clipboard.writeText(value);
            const old = btn.textContent;
            btn.textContent = '✓ Nusxalandi';
            setTimeout(() => (btn.textContent = old), 1500);
        } catch {
            prompt('Nusxa oling:', value);
        }
    };
    document.querySelectorAll('[data-copy]').forEach((btn) =>
        btn.addEventListener('click', () => copy(btn, btn.dataset.copy)));
    document.querySelectorAll('[data-copy-link]').forEach((btn) =>
        btn.addEventListener('click', () => copy(btn, location.origin + btn.dataset.copyLink)));

    // Parol maydonlari: ko'rsatish/yashirish tugmasi
    document.querySelectorAll('input[type=password]').forEach((input) => {
        const wrap = document.createElement('div');
        wrap.className = 'pw-wrap';
        input.parentNode.insertBefore(wrap, input);
        wrap.appendChild(input);
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'pw-toggle';
        btn.textContent = '👁';
        btn.setAttribute('aria-label', 'Parolni ko‘rsatish');
        btn.addEventListener('click', () => {
            const show = input.type === 'password';
            input.type = show ? 'text' : 'password';
            btn.textContent = show ? '🙈' : '👁';
            btn.setAttribute('aria-label', show ? 'Parolni yashirish' : 'Parolni ko‘rsatish');
        });
        wrap.appendChild(btn);
    });

    // Yangi parol kuchi ko'rsatkichi (faqat maslahat; yakuniy tekshiruv serverda)
    const newPw = document.querySelector('input[name=password1]');
    if (newPw) {
        const bar = document.createElement('div');
        bar.className = 'strength';
        const fill = document.createElement('i');
        bar.appendChild(fill);
        const text = document.createElement('p');
        text.className = 'strength-text';
        newPw.closest('.pw-wrap').after(bar, text);
        const labels = ['Juda kuchsiz', 'Kuchsiz', 'O‘rtacha', 'Yaxshi', 'Kuchli'];
        const colors = ['#dc2626', '#f97316', '#eab308', '#22c55e', '#059669'];
        const score = (pw) => {
            let s = 0;
            if (pw.length >= 10) s++;
            if (pw.length >= 14) s++;
            if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) s++;
            if (/\d/.test(pw)) s++;
            if (/[^A-Za-z0-9]/.test(pw)) s++;
            return pw.length < 10 ? Math.min(s, 1) : Math.min(s, 4);
        };
        const update = () => {
            const pw = newPw.value;
            if (!pw) { fill.style.width = '0'; text.textContent = ''; return; }
            const s = score(pw);
            fill.style.width = `${(s + 1) * 20}%`;
            fill.style.background = colors[s];
            text.textContent = `${labels[s]}${pw.length < 10 ? ' — kamida 10 belgi kerak' : ''} · yakuniy tekshiruv serverda`;
        };
        newPw.addEventListener('input', update);
    }
});
