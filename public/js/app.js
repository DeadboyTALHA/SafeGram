// public/js/app.js
// Sprint 1: no real API calls yet. This just prevents the disabled
// placeholder forms from doing anything unexpected if a user presses Enter.

document.addEventListener('DOMContentLoaded', () => {
  const forms = document.querySelectorAll('form');
  forms.forEach((form) => {
    form.addEventListener('submit', (event) => {
      event.preventDefault();
      console.log('Form wiring arrives in Sprint 2.');
    });
  });
});