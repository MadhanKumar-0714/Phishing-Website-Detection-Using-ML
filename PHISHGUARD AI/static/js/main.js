/**
 * PhishGuard AI - Main Client JavaScript
 * Handles dynamic interactions, form validation, loading states, XAI visualization tabs, and feature filtering.
 */

document.addEventListener("DOMContentLoaded", () => {
    const urlForm = document.getElementById("urlForm");
    const urlInput = document.getElementById("urlInput");
    const analyzeBtn = document.getElementById("analyzeBtn");
    const loadingBanner = document.getElementById("loadingBanner");

    // Form submission loading state
    if (urlForm) {
        urlForm.addEventListener("submit", (e) => {
            const rawVal = urlInput.value.trim();
            if (!rawVal) {
                e.preventDefault();
                alert("Please enter a valid website URL.");
                return;
            }

            // Disable button and reveal spinner
            if (analyzeBtn && loadingBanner) {
                const btnText = analyzeBtn.querySelector(".btn-text");
                const btnLoading = analyzeBtn.querySelector(".btn-loading");

                if (btnText && btnLoading) {
                    btnText.classList.add("d-none");
                    btnLoading.classList.remove("d-none");
                }
                analyzeBtn.setAttribute("disabled", "true");
                loadingBanner.classList.remove("d-none");
            }
        });
    }
});

/**
 * Populates the URL input field with a chosen benchmark example.
 */
function populateUrl(exampleUrl) {
    const input = document.getElementById("urlInput");
    if (input) {
        input.value = exampleUrl;
        input.focus();
        input.scrollIntoView({ behavior: "smooth", block: "center" });

        // Visual feedback flash
        const searchCard = document.querySelector(".search-card");
        if (searchCard) {
            searchCard.style.borderColor = "var(--accent-blue)";
            setTimeout(() => {
                searchCard.style.borderColor = "var(--border-color)";
            }, 800);
        }
    }
}

/**
 * Switches between the Explainable AI (XAI) visualizations (All or Individual).
 */
function switchXaiTab(tabId) {
    // 1. Update button states
    const buttons = document.querySelectorAll(".xai-tab-btn");
    buttons.forEach(btn => btn.classList.remove("active"));

    // Find and activate corresponding button
    const activeBtn = Array.from(buttons).find(btn => {
        const onclickAttr = btn.getAttribute("onclick") || "";
        return onclickAttr.includes(`'${tabId}'`);
    });
    if (activeBtn) {
        activeBtn.classList.add("active");
    }

    const contents = document.querySelectorAll(".xai-tab-content");
    const gridContainer = document.querySelector(".xai-grid-2col");

    // 2. Tab-All: Show all 3 visualizations together
    if (tabId === "tab-all") {
        contents.forEach(content => {
            content.classList.remove("d-none");
            content.classList.add("active");
        });
        if (gridContainer) {
            gridContainer.style.display = "grid";
        }
    } else {
        // Individual Tab: Hide all and show selected
        contents.forEach(content => {
            content.classList.add("d-none");
            content.classList.remove("active");
        });

        const targetContent = document.getElementById(tabId);
        if (targetContent) {
            targetContent.classList.remove("d-none");
            targetContent.classList.add("active");
        }

        // Adjust 2-column grid container display
        if (gridContainer) {
            if (tabId === "tab-radar" || tabId === "tab-progression") {
                gridContainer.style.display = "block";
            } else {
                gridContainer.style.display = "none";
            }
        }
    }
}

/**
 * Toggles visibility of the 81-feature raw input inspection accordion.
 */
function toggleAccordion(accordionId) {
    const content = document.getElementById(accordionId);
    const icon = document.getElementById("accordionIcon");

    if (content) {
        const isHidden = content.classList.contains("d-none");
        if (isHidden) {
            content.classList.remove("d-none");
            if (icon) icon.classList.add("open");
        } else {
            content.classList.add("d-none");
            if (icon) icon.classList.remove("open");
        }
    }
}

/**
 * Filters the 81-feature data table by keyword in real time.
 */
function filterFeatures() {
    const input = document.getElementById("featureSearch");
    const filter = input.value.toLowerCase();
    const table = document.getElementById("featuresDataTable");
    const countBadge = document.getElementById("featureCountBadge");

    if (!table) return;

    const rows = table.getElementsByTagName("tbody")[0].getElementsByTagName("tr");
    let visibleCount = 0;

    for (let i = 0; i < rows.length; i++) {
        const featureCell = rows[i].getElementsByTagName("td")[1];
        if (featureCell) {
            const txtValue = featureCell.textContent || featureCell.innerText;
            if (txtValue.toLowerCase().indexOf(filter) > -1) {
                rows[i].style.display = "";
                visibleCount++;
            } else {
                rows[i].style.display = "none";
            }
        }
    }

    if (countBadge) {
        countBadge.innerText = `Showing ${visibleCount} of ${rows.length} features`;
    }
}
