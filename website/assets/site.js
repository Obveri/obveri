const modal = document.querySelector("#modal");
const closeButton = document.querySelector(".close");
const tabs = [...document.querySelectorAll('[role="tab"]')];
const backgroundElements = [...document.body.children].filter((element) => element !== modal);
let returnFocus;

function setBackgroundInert(inert) {
  backgroundElements.forEach((element) => {
    element.inert = inert;
  });
}

function openModal(event) {
  returnFocus = event.currentTarget;
  modal.classList.add("open");
  modal.setAttribute("aria-hidden", "false");
  setBackgroundInert(true);
  closeButton.focus();
}

function closeModal() {
  modal.classList.remove("open");
  modal.setAttribute("aria-hidden", "true");
  setBackgroundInert(false);
  returnFocus?.focus();
}

function containModalFocus(event) {
  if (event.key === 'Tab' && modal.classList.contains("open")) {
    event.preventDefault();
    closeButton.focus();
  }
}

document.querySelectorAll("[data-open]").forEach((button) => {
  button.addEventListener("click", openModal);
});
closeButton.addEventListener("click", closeModal);
modal.addEventListener("click", (event) => {
  if (event.target === modal) closeModal();
});
modal.addEventListener("keydown", containModalFocus);

function selectTab(tab) {
  tabs.forEach((item) => {
    const selected = item === tab;
    const panel = document.querySelector(`#${item.getAttribute("aria-controls")}`);
    item.setAttribute("aria-selected", String(selected));
    item.tabIndex = selected ? 0 : -1;
    panel.classList.toggle("active", selected);
    panel.hidden = !selected;
  });
  tab.focus();
}

tabs.forEach((tab, index) => {
  tab.addEventListener("click", () => selectTab(tab));
  tab.addEventListener("keydown", (event) => {
    let target;
    if (event.key === "ArrowRight") target = tabs[(index + 1) % tabs.length];
    if (event.key === "ArrowLeft") target = tabs[(index - 1 + tabs.length) % tabs.length];
    if (event.key === "Home") target = tabs[0];
    if (event.key === "End") target = tabs.at(-1);
    if (target) {
      event.preventDefault();
      selectTab(target);
    }
  });
});

addEventListener("keydown", (event) => {
  if (event.key === "Escape" && modal.classList.contains("open")) closeModal();
});
