(() => {
  const tauri = window.__TAURI__;
  const root = document.documentElement;
  const system = window.matchMedia("(prefers-color-scheme: dark)");
  let preference = "light";

  function apply(mode, resolved) {
    preference = mode ?? "system";
    root.dataset.theme = preference === "system"
      ? (resolved ?? (system.matches ? "dark" : "light"))
      : preference;
  }

  // Resolve the native preference before painting the first frame of the launcher.
  async function init() {
    if (tauri) {
      const [mode, resolved] = await tauri.core.invoke("get_app_theme");
      apply(mode, resolved);
      await tauri.window.getCurrentWindow().onThemeChanged(({ payload }) => {
        if (preference === "system") apply("system", payload);
      });
    } else {
      const saved = localStorage.getItem("apusdesk.theme");
      apply(["dark", "system"].includes(saved) ? saved : "light");
      system.addEventListener("change", () => {
        if (preference === "system") apply("system");
      });
    }
  }

  const ready = init().catch((error) => {
    if (!root.dataset.theme) apply("light");
    console.warn("Theme initialization:", error);
  });

  document.addEventListener("DOMContentLoaded", async () => {
    const select = document.getElementById("theme-select");
    await ready;
    select.value = preference;
    select.disabled = false;
    select.addEventListener("change", async () => {
      const next = select.value;
      select.disabled = true;
      try {
        if (tauri) {
          const resolved = await tauri.core.invoke("set_app_theme", {
            theme: next === "system" ? null : next,
          });
          apply(next, resolved);
        } else {
          apply(next);
          localStorage.setItem("apusdesk.theme", next);
        }
      } catch (error) {
        select.value = preference;
        console.warn("Theme change:", error);
      } finally {
        select.disabled = false;
      }
    });
  });
})();
