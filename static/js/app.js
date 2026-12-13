/* ============================================================================
   CYBERSHIELD AI — GLOBAL INTERACTIVE SHELL & UTILITIES
============================================================================ */

(function () {
    "use strict";

    const SIDEBAR_STORAGE_KEY = "cybershield_sidebar_collapsed";
    const THEME_STORAGE_KEY = "cybershield_theme_hannya";

    document.addEventListener("DOMContentLoaded", function () {
        initThemeToggle();
        initSidebarShell();
        initFlashNotices();
        initCommandPalette();
        initSortableTables();
        initCopyButtons();
    });

    /* ------------------------------------------------------------------------
       0. THEME TOGGLE (LIGHT / DARK)
    ------------------------------------------------------------------------ */
    function initThemeToggle() {
        const buttons = document.querySelectorAll("[data-theme-toggle]");
        if (!buttons.length) return;

        function getTheme() {
            return document.documentElement.dataset.theme === "light" ? "light" : "dark";
        }

        function syncButtons(theme) {
            const label = theme === "light" ? "Switch to dark mode" : "Switch to light mode";
            const text = theme === "light" ? "Dark" : "Light";
            buttons.forEach(function (btn) {
                btn.setAttribute("aria-label", label);
                btn.setAttribute("title", label);
                const span = btn.querySelector("[data-theme-label]");
                if (span) span.textContent = text;
            });
        }

        syncButtons(getTheme());

        buttons.forEach(function (btn) {
            btn.addEventListener("click", function () {
                const next = getTheme() === "light" ? "dark" : "light";
                document.documentElement.dataset.theme = next;
                try {
                    localStorage.setItem(THEME_STORAGE_KEY, next);
                } catch (err) {
                    // Ignore storage error
                }
                syncButtons(next);
                document.dispatchEvent(new CustomEvent("cybershield:themechange", { detail: { theme: next } }));
            });
        });
    }

    /* ------------------------------------------------------------------------
       1. SIDEBAR COLLAPSE & MOBILE DRAWER
    ------------------------------------------------------------------------ */
    function initSidebarShell() {
        const shell = document.getElementById("csShell");
        const collapseBtn = document.getElementById("csCollapseBtn");
        const mobileMenuBtn = document.getElementById("csMobileMenuBtn");
        const mobileOverlay = document.getElementById("csMobileOverlay");

        if (!shell) return;

        try {
            if (localStorage.getItem(SIDEBAR_STORAGE_KEY) === "1") {
                shell.classList.add("sidebar-collapsed");
            }
        } catch (err) {
            // Ignore storage access failures in restricted browsers
        }

        if (collapseBtn) {
            collapseBtn.addEventListener("click", function () {
                const collapsed = shell.classList.toggle("sidebar-collapsed");
                collapseBtn.setAttribute("aria-expanded", String(!collapsed));
                try {
                    localStorage.setItem(SIDEBAR_STORAGE_KEY, collapsed ? "1" : "0");
                } catch (err) {
                    // Ignore storage error
                }
            });
        }

        function closeMobileNav() {
            shell.classList.remove("mobile-nav-open");
            if (mobileMenuBtn) {
                mobileMenuBtn.setAttribute("aria-expanded", "false");
            }
        }

        if (mobileMenuBtn) {
            mobileMenuBtn.addEventListener("click", function () {
                const isOpen = shell.classList.toggle("mobile-nav-open");
                mobileMenuBtn.setAttribute("aria-expanded", String(isOpen));
            });
        }

        if (mobileOverlay) {
            mobileOverlay.addEventListener("click", closeMobileNav);
        }

        document.addEventListener("keydown", function (event) {
            if (event.key === "Escape") {
                closeMobileNav();
            }
        });
    }

    /* ------------------------------------------------------------------------
       2. DISMISSIBLE FLASH NOTICES
    ------------------------------------------------------------------------ */
    function initFlashNotices() {
        document.querySelectorAll(".notice .notice-dismiss").forEach(function (btn) {
            btn.addEventListener("click", function () {
                const notice = btn.closest(".notice");
                if (!notice) return;
                notice.style.opacity = "0";
                notice.style.transform = "translateY(-4px)";
                notice.style.transition = "opacity 0.18s ease, transform 0.18s ease";
                setTimeout(function () {
                    notice.remove();
                }, 180);
            });
        });
    }

    /* ------------------------------------------------------------------------
       3. COMMAND PALETTE (CTRL+K / CMD+K)
    ------------------------------------------------------------------------ */
    function initCommandPalette() {
        const backdrop = document.getElementById("csCmdBackdrop");
        const input = document.getElementById("csCmdInput");
        const list = document.getElementById("csCmdList");
        const triggers = document.querySelectorAll("[data-open-cmd]");

        if (!backdrop || !input || !list) return;

        const items = Array.from(list.querySelectorAll(".cs-cmd-item"));
        let activeIndex = 0;

        function getVisibleItems() {
            return items.filter(function (item) {
                return item.style.display !== "none";
            });
        }

        function updateSelection() {
            const visible = getVisibleItems();
            items.forEach(function (item) {
                item.classList.remove("selected");
            });
            if (visible.length > 0) {
                if (activeIndex < 0) activeIndex = visible.length - 1;
                if (activeIndex >= visible.length) activeIndex = 0;
                visible[activeIndex].classList.add("selected");
                visible[activeIndex].scrollIntoView({ block: "nearest" });
            }
        }

        function openPalette() {
            backdrop.classList.add("active");
            input.value = "";
            items.forEach(function (item) {
                item.style.display = "flex";
            });
            activeIndex = 0;
            updateSelection();
            setTimeout(function () {
                input.focus();
            }, 30);
        }

        function closePalette() {
            backdrop.classList.remove("active");
        }

        triggers.forEach(function (btn) {
            btn.addEventListener("click", openPalette);
        });

        backdrop.addEventListener("click", function (event) {
            if (event.target === backdrop) {
                closePalette();
            }
        });

        input.addEventListener("input", function () {
            const query = input.value.trim().toLowerCase();
            items.forEach(function (item) {
                const text = (item.dataset.keywords || item.textContent || "").toLowerCase();
                item.style.display = !query || text.includes(query) ? "flex" : "none";
            });
            activeIndex = 0;
            updateSelection();
        });

        input.addEventListener("keydown", function (event) {
            const visible = getVisibleItems();
            if (event.key === "ArrowDown") {
                event.preventDefault();
                activeIndex++;
                updateSelection();
            } else if (event.key === "ArrowUp") {
                event.preventDefault();
                activeIndex--;
                updateSelection();
            } else if (event.key === "Enter") {
                event.preventDefault();
                if (visible[activeIndex]) {
                    visible[activeIndex].click();
                }
            } else if (event.key === "Escape") {
                closePalette();
            }
        });

        items.forEach(function (item) {
            item.addEventListener("click", function () {
                const href = item.dataset.href;
                if (href) {
                    window.location.href = href;
                }
                closePalette();
            });
        });

        document.addEventListener("keydown", function (event) {
            if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
                event.preventDefault();
                if (backdrop.classList.contains("active")) {
                    closePalette();
                } else {
                    openPalette();
                }
            } else if (event.key === "Escape" && backdrop.classList.contains("active")) {
                closePalette();
            }
        });
    }

    /* ------------------------------------------------------------------------
       4. SORTABLE DATA TABLES
    ------------------------------------------------------------------------ */
    function initSortableTables() {
        document.querySelectorAll("table[data-sortable]").forEach(function (table) {
            const headers = Array.from(table.querySelectorAll("thead th.sortable"));
            const tbody = table.querySelector("tbody");
            if (!tbody) return;

            headers.forEach(function (th, colIndex) {
                th.addEventListener("click", function () {
                    const currentDir = th.classList.contains("sort-asc") ? "asc"
                        : th.classList.contains("sort-desc") ? "desc" : null;
                    const nextDir = currentDir === "asc" ? "desc" : "asc";
                    const sortType = th.dataset.sortType || "text";

                    headers.forEach(function (h) {
                        h.classList.remove("sort-asc", "sort-desc");
                    });
                    th.classList.add(nextDir === "asc" ? "sort-asc" : "sort-desc");

                    const rows = Array.from(tbody.querySelectorAll("tr"));
                    rows.sort(function (a, b) {
                        const cellA = a.children[colIndex];
                        const cellB = b.children[colIndex];
                        const rawA = (cellA?.dataset.sortValue ?? cellA?.textContent ?? "").trim();
                        const rawB = (cellB?.dataset.sortValue ?? cellB?.textContent ?? "").trim();

                        let cmp = 0;
                        if (sortType === "number") {
                            const numA = parseFloat(rawA.replace(/[^0-9.-]/g, "")) || 0;
                            const numB = parseFloat(rawB.replace(/[^0-9.-]/g, "")) || 0;
                            cmp = numA - numB;
                        } else {
                            cmp = rawA.localeCompare(rawB, undefined, { numeric: true, sensitivity: "base" });
                        }
                        return nextDir === "asc" ? cmp : -cmp;
                    });

                    rows.forEach(function (row) {
                        tbody.appendChild(row);
                    });
                });
            });
        });
    }

    /* ------------------------------------------------------------------------
       5. COPY TO CLIPBOARD HELPERS & TOAST
    ------------------------------------------------------------------------ */
    function initCopyButtons() {
        document.addEventListener("click", function (event) {
            const btn = event.target.closest("[data-copy-text]");
            if (!btn) return;
            const text = btn.dataset.copyText || "";
            if (!text || !navigator.clipboard) return;
            navigator.clipboard.writeText(text).then(function () {
                const orig = btn.textContent;
                btn.textContent = "Copied";
                setTimeout(function () {
                    btn.textContent = orig;
                }, 1400);
            }).catch(function () {
                // Ignore clipboard errors
            });
        });
    }

    window.CyberShieldUI = {
        exportCsv: function (filename, headers, rows) {
            const escapeCell = function (val) {
                const str = String(val ?? "").replace(/"/g, '""');
                return '"' + str + '"';
            };
            const lines = [headers.map(escapeCell).join(",")];
            rows.forEach(function (row) {
                lines.push(row.map(escapeCell).join(","));
            });
            const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8;" });
            const url = URL.createObjectURL(blob);
            const link = document.createElement("a");
            link.href = url;
            link.download = filename;
            document.body.appendChild(link);
            link.click();
            document.body.removeChild(link);
            URL.revokeObjectURL(url);
        }
    };
})();
