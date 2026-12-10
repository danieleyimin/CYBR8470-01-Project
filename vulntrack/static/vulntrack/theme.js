(() => {
  const root = document.documentElement;
  const savedTheme = localStorage.getItem('vulntrack-theme');
  const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;

  root.dataset.theme = savedTheme === 'light' || savedTheme === 'dark'
    ? savedTheme
    : (prefersDark ? 'dark' : 'light');

  document.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('[data-theme-toggle]').forEach((button) => {
      const updateButton = () => {
        const dark = root.dataset.theme === 'dark';
        button.setAttribute('aria-pressed', String(dark));
        button.setAttribute('aria-label', `Switch to ${dark ? 'light' : 'dark'} theme`);
        button.title = `Switch to ${dark ? 'light' : 'dark'} theme`;
        button.querySelector('.theme-toggle-label').textContent = `${dark ? 'Light' : 'Dark'} mode`;
        button.querySelector('[aria-hidden="true"]').textContent = dark ? '☀' : '☾';
      };

      button.addEventListener('click', () => {
        root.dataset.theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
        localStorage.setItem('vulntrack-theme', root.dataset.theme);
        updateButton();
      });

      updateButton();
    });
  });
})();
