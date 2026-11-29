// Dark mode removed (22 Nov 2026) — the site is always light mode.
// Force light and clear any previously saved dark preference so it
// can never re-apply (including for visitors whose system is dark).
(function applyInitialTheme() {
    try { localStorage.setItem("freeontools_theme", "light"); } catch (e) {}
    document.documentElement.removeAttribute("data-theme");
})();

function loadHTML(file, placeholderId, callback) {
    return fetch(file, { cache: "no-store" })
        .then(response => {
            if (!response.ok) {
                throw new Error(`${file} failed to load with status ${response.status}`);
            }
            return response.text();
        })
        .then(data => {
            const placeholder = document.getElementById(placeholderId);
            if (placeholder) {
                placeholder.innerHTML = data;
                if (callback) callback();
            }
            return data;
        })
        .catch(error => {
            console.error(`script.js: Error loading ${file}:`, error);
            throw error;
        });
}

function initializeHeaderScripts() {
    const hamburgerBtn = document.querySelector(".hamburger-btn");
    const hamburgerContent = document.querySelector(".hamburger-content");
    const dropdownBtn = document.querySelector(".dropbtn");
    const dropdown = document.querySelector(".dropdown");
    const dropdownCloseBtn = document.querySelector(".dropdown .dropdown-content .close-btn");
    const navDropdownBtn = document.querySelector(".nav-has-dropdown .nav-dropdown-btn");
    const navDropdown = document.querySelector(".nav-has-dropdown");
    const navCloseBtn = document.querySelector(".nav-has-dropdown .dropdown-content .close-btn");
    const navDropdownContent = document.querySelector(".nav-has-dropdown .dropdown-content");
    const scrollUpBtn = document.querySelector(".nav-has-dropdown .dropdown-content .dropdown-scroll-up-btn");
    const languageBtn = document.querySelector(".language-btn");
    const languageBox = document.querySelector(".language");

    // Ensure menus start closed
    if (dropdown) dropdown.classList.remove("active");
    if (navDropdown) navDropdown.classList.remove("active");
    if (hamburgerContent) hamburgerContent.classList.remove("active");

    if (dropdownBtn && dropdown) {
        dropdownBtn.addEventListener("click", (e) => {
            e.stopPropagation();
            dropdown.classList.toggle("active");
        });
    }

    if (dropdownCloseBtn && dropdown) {
        dropdownCloseBtn.addEventListener("click", () => {
            dropdown.classList.remove("active");
        });
    }

    if (navDropdownBtn && navDropdown) {
        navDropdownBtn.addEventListener("click", (e) => {
            e.stopPropagation();
            navDropdown.classList.toggle("active");
        });
    }

    if (navCloseBtn && navDropdown) {
        navCloseBtn.addEventListener("click", () => {
            navDropdown.classList.remove("active");
        });
    }

    if (navDropdownContent && scrollUpBtn) {
        navDropdownContent.addEventListener("scroll", () => {
            navDropdownContent.classList.toggle("scrolled", navDropdownContent.scrollTop > 100);
        });
        scrollUpBtn.addEventListener("click", () => {
            navDropdownContent.scrollTo({ top: 0, behavior: "smooth" });
        });
    }

    if (hamburgerBtn && hamburgerContent) {
        hamburgerBtn.addEventListener("click", (e) => {
            e.stopPropagation();
            hamburgerContent.classList.toggle("active");
        });
        const hamCloseBtn = hamburgerContent.querySelector(".hamburger-close-btn");
        if (hamCloseBtn) {
            hamCloseBtn.addEventListener("click", (e) => {
                e.stopPropagation();
                hamburgerContent.classList.remove("active");
            });
        }
    }

    if (languageBtn && languageBox) {
        languageBtn.addEventListener("click", (e) => {
            e.stopPropagation();
            languageBox.classList.toggle("active");
        });
    }

    // Close open menus on outside click or Escape
    document.addEventListener("click", (e) => {
        if (dropdown && !dropdown.contains(e.target)) dropdown.classList.remove("active");
        if (navDropdown && !navDropdown.contains(e.target)) navDropdown.classList.remove("active");
        if (hamburgerContent && !hamburgerContent.contains(e.target) && e.target !== hamburgerBtn) {
            hamburgerContent.classList.remove("active");
        }
    });

    document.addEventListener("keydown", (e) => {
        if (e.key === "Escape") {
            if (dropdown) dropdown.classList.remove("active");
            if (navDropdown) navDropdown.classList.remove("active");
            if (hamburgerContent) hamburgerContent.classList.remove("active");
        }
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
            const searchInput = document.getElementById("tool-search");
            if (searchInput) {
                e.preventDefault();
                searchInput.focus();
                searchInput.select();
            }
        }
    });
}

function initializeFooterScripts() {
    const scrollUpBtn = document.querySelector(".scroll-up-btn");
    if (!scrollUpBtn) return;

    scrollUpBtn.addEventListener("click", () => {
        window.scrollTo({ top: 0, behavior: "smooth" });
    });

    window.addEventListener("scroll", () => {
        scrollUpBtn.style.display = window.scrollY > 300 ? "flex" : "none";
    });
}

function initializeHomepageDiscovery() {
    const searchInput = document.getElementById("tool-search");
    const clearBtn = document.getElementById("search-clear-btn");
    const statusEl = document.getElementById("search-count-status");
    const pills = document.querySelectorAll(".category-pill");
    const categories = document.querySelectorAll(".category[data-category]");
    const noResultsBox = document.getElementById("no-results-box");

    if (!searchInput || !categories.length) return;

    let activeCategory = "all";

    function applyFilters() {
        const query = searchInput.value.trim().toLowerCase();
        if (clearBtn) clearBtn.classList.toggle("visible", query.length > 0);

        let totalVisible = 0;

        categories.forEach(cat => {
            const catId = cat.getAttribute("data-category");
            const matchesCat = activeCategory === "all" || activeCategory === catId;
            const cards = cat.querySelectorAll(".tool-box");
            let catVisible = 0;

            cards.forEach(card => {
                const text = card.textContent.toLowerCase();
                const matchesSearch = !query || text.includes(query);
                const show = matchesCat && matchesSearch;
                card.classList.toggle("hidden-by-search", !show);
                if (show) {
                    catVisible++;
                    totalVisible++;
                }
            });

            cat.classList.toggle("hidden-by-filter", catVisible === 0);
        });

        if (statusEl) {
            if (query) {
                statusEl.textContent = `Showing ${totalVisible} tool${totalVisible === 1 ? "" : "s"} for "${searchInput.value.trim()}"`;
            } else if (activeCategory !== "all") {
                statusEl.textContent = `Showing ${totalVisible} tools in this category`;
            } else {
                statusEl.textContent = "";
            }
        }

        if (noResultsBox) {
            noResultsBox.classList.toggle("visible", totalVisible === 0);
        }
    }

    searchInput.addEventListener("input", () => { applyFilters(); renderSuggestions(); });

    if (clearBtn) {
        clearBtn.addEventListener("click", () => {
            searchInput.value = "";
            applyFilters();
            hideSuggestions();
            searchInput.focus();
        });
    }

    pills.forEach(pill => {
        pill.addEventListener("click", () => {
            pills.forEach(p => p.classList.remove("active"));
            pill.classList.add("active");
            activeCategory = pill.getAttribute("data-filter") || "all";
            applyFilters();
            // v3 fix: after filtering, move the page to the results so the
            // chosen category is actually visible (it sits below the fold).
            if (activeCategory === "all") {
                window.scrollTo({ top: 0, behavior: "smooth" });
            } else {
                const target = document.querySelector(`.category[data-category="${activeCategory}"]`);
                if (target) {
                    const y = target.getBoundingClientRect().top + window.scrollY - 80;
                    window.scrollTo({ top: y, behavior: "smooth" });
                }
            }
        });
    });

    // v3 fix: header "SEO Tools" / "Text Tools" links jump to a category
    // section that may be hidden by the active pill filter, so the page
    // would not move. Clear the filter first (without scrolling) so the
    // target section is visible when the browser performs the jump.
    document.querySelectorAll('a[href^="/#cat-"], a[href^="#cat-"]').forEach(link => {
        link.addEventListener("click", () => {
            if (activeCategory === "all") return;
            pills.forEach(p => p.classList.remove("active"));
            const allPill = document.querySelector('.category-pill[data-filter="all"]');
            if (allPill) allPill.classList.add("active");
            activeCategory = "all";
            applyFilters();
        });
    });

    // Search suggestions dropdown (v3): as the visitor types, show matching
    // tools under the search box; clicking one opens that tool directly.
    const suggestionsBox = document.getElementById("search-suggestions");
    const catLabels = {};
    pills.forEach(p => { catLabels[p.getAttribute("data-filter")] = p.textContent.trim(); });
    const allTools = [];
    const seenUrls = new Set();
    document.querySelectorAll(".category[data-category] .tool-box").forEach(card => {
        const url = card.getAttribute("href");
        if (!url || seenUrls.has(url)) return;
        seenUrls.add(url);
        const nameEl = card.querySelector("span");
        const iconEl = card.querySelector("i");
        const catEl = card.closest(".category[data-category]");
        allTools.push({
            name: nameEl ? nameEl.textContent.trim() : card.textContent.trim(),
            url: url,
            icon: iconEl ? iconEl.className : "fas fa-wrench",
            cat: catEl ? (catLabels[catEl.getAttribute("data-category")] || "") : ""
        });
    });

    function esc(s) { return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;"); }
    function highlightName(name, q) {
        const i = name.toLowerCase().indexOf(q);
        if (i < 0) return esc(name);
        return esc(name.slice(0, i)) + "<strong>" + esc(name.slice(i, i + q.length)) + "</strong>" + esc(name.slice(i + q.length));
    }

    let currentSuggestions = [];
    function hideSuggestions() {
        if (suggestionsBox) suggestionsBox.classList.remove("visible");
        currentSuggestions = [];
    }
    function renderSuggestions() {
        if (!suggestionsBox) return;
        const q = searchInput.value.trim().toLowerCase();
        if (q.length < 2) { hideSuggestions(); return; }
        const starts = [], contains = [];
        allTools.forEach(t => {
            const n = t.name.toLowerCase();
            if (n.startsWith(q)) starts.push(t);
            else if (n.includes(q)) contains.push(t);
        });
        starts.sort((a, b) => a.name.localeCompare(b.name));
        contains.sort((a, b) => a.name.localeCompare(b.name));
        currentSuggestions = starts.concat(contains).slice(0, 8);
        if (currentSuggestions.length === 0) {
            suggestionsBox.innerHTML = `<div class="search-suggestion-empty">No tools found for "${esc(searchInput.value.trim())}"</div>`;
        } else {
            suggestionsBox.innerHTML = currentSuggestions.map(t => `
                <a href="${t.url}" class="search-suggestion" role="option">
                    <i class="${t.icon}"></i>
                    <span class="suggestion-name">${highlightName(t.name, q)}</span>
                    <span class="suggestion-cat">${esc(t.cat)}</span>
                </a>`).join("");
        }
        suggestionsBox.classList.add("visible");
    }

    searchInput.addEventListener("keydown", (e) => {
        if (e.key === "Enter") {
            if (currentSuggestions.length > 0) {
                e.preventDefault();
                window.location.href = currentSuggestions[0].url;
            }
        } else if (e.key === "Escape") {
            hideSuggestions();
        }
    });

    if (suggestionsBox) {
        suggestionsBox.addEventListener("mousedown", (e) => {
            const item = e.target.closest(".search-suggestion");
            if (item) {
                e.preventDefault();
                window.location.href = item.getAttribute("href");
            }
        });
    }

    document.addEventListener("click", (e) => {
        if (suggestionsBox && e.target instanceof Element && !e.target.closest(".hero-search-wrapper")) hideSuggestions();
    });
}

const ALL_TOOLS = [
    ["/word-counter", "Word Counter", "fas fa-sort-numeric-up"],
    ["/qr-code-generator", "QR Code Generator", "fas fa-qrcode"],
    ["/json-formatter", "JSON Formatter", "fas fa-code"],
    ["/simple-emi-calculator", "Simple EMI Calculator", "fas fa-calculator"],
    ["/image-compressor-simple", "Image Compressor (Simple)", "fas fa-compress-alt"],
    ["/random-password-generator", "Random Password Generator", "fas fa-lock"],
    ["/age-calculator", "Age Calculator", "fas fa-birthday-cake"],
    ["/lorem-ipsum-generator", "Lorem Ipsum Generator", "fas fa-paragraph"],
    ["/uuid-generator", "UUID Generator", "fas fa-fingerprint"],
    ["/unit-converter", "Unit Converter", "fas fa-ruler"],
    ["/youtube-thumbnail-downloader", "YouTube Thumbnail Downloader", "fab fa-youtube"],
    ["/meta-tag-generator", "Meta Tag Generator", "fas fa-tags"],
    ["/utm-link-builder", "UTM Link Builder", "fas fa-link"],
    ["/schema-markup-generator", "Schema Markup Generator", "fas fa-code"],
    ["/serp-preview-tool", "SERP Preview Tool", "fas fa-search"],
    ["/keyword-density-checker", "Keyword Density Checker", "fas fa-key"],
    ["/slug-generator", "Slug Generator", "fas fa-link"],
    ["/robots-txt-generator", "robots.txt Generator", "fas fa-robot"],
    ["/sitemap-generator-simple", "Sitemap Generator (Simple)", "fas fa-sitemap"],
    ["/open-graph-tag-generator", "Open Graph Tag Generator", "fas fa-share-alt"],
    ["/canonical-tag-generator", "Canonical Tag Generator", "fas fa-link"],
    ["/hreflang-tag-generator", "Hreflang Tag Generator", "fas fa-globe"],
    ["/meta-description-length-checker", "Meta Description Length Checker", "fas fa-align-left"],
    ["/title-tag-length-checker", "Title Tag Length Checker", "fas fa-heading"],
    ["/backlink-anchor-text-generator", "Backlink Anchor Text Generator", "fas fa-anchor"],
    ["/google-analytics-code-generator", "Google Analytics Code Generator", "fab fa-google"],
    ["/social-share-button-generator", "Social Share Button Generator", "fas fa-share"],
    ["/alt-text-generator", "Alt Text Generator", "fas fa-image"],
    ["/301-redirect-generator", "301 Redirect Generator", "fas fa-arrow-right"],
    ["/twitter-card-generator", "Twitter Card Generator", "fab fa-twitter"],
    ["/keyword-combiner", "Keyword Combiner", "fas fa-plus"],
    ["/ppc-ad-preview-tool", "PPC Ad Preview Tool", "fas fa-ad"],
    ["/breadcrumb-generator", "Breadcrumb Generator", "fas fa-route"],
    ["/seo-audit-checklist", "SEO Audit Checklist", "fas fa-check"],
    ["/random-name-generator", "Random Name Generator", "fas fa-user"],
    ["/title-capitalization-tool", "Title Capitalization Tool", "fas fa-text-height"],
    ["/fancy-text-generator", "Fancy Text Generator", "fas fa-font"],
    ["/readability-score-checker", "Readability Score Checker", "fas fa-book"],
    ["/story-idea-generator", "Story Idea Generator", "fas fa-lightbulb"],
    ["/sentence-case-converter", "Sentence Case Converter", "fas fa-text-width"],
    ["/text-to-speech-simple", "Text to Speech (Simple)", "fas fa-volume-up"],
    ["/reverse-text-generator", "Reverse Text Generator", "fas fa-backward"],
    ["/text-to-ascii-art", "Text to ASCII Art", "fas fa-paint-brush"],
    ["/synonym-finder", "Synonym Finder", "fas fa-exchange-alt"],
    ["/acronym-generator", "Acronym Generator", "fas fa-compress"],
    ["/text-randomizer", "Text Randomizer", "fas fa-random"],
    ["/passive-voice-detector", "Passive Voice Detector", "fas fa-eye"],
    ["/text-diff-checker", "Text Diff Checker", "fas fa-not-equal"],
    ["/paraphrase-tool-simple", "Paraphrase Tool (Simple)", "fas fa-retweet"],
    ["/bullet-point-generator", "Bullet Point Generator", "fas fa-list-ul"],
    ["/text-to-morse-code", "Text to Morse Code", "fas fa-ellipsis-h"],
    ["/word-cloud-generator-simple", "Word Cloud Generator (Simple)", "fas fa-cloud"],
    ["/text-to-binary-converter", "Text to Binary Converter", "fas fa-code"],
    ["/hashtag-generator", "Hashtag Generator", "fas fa-hashtag"],
    ["/text-expander", "Text Expander", "fas fa-expand"],
    ["/email-signature-generator", "Email Signature Generator", "fas fa-envelope"],
    ["/text-to-hex-converter", "Text to Hex Converter", "fas fa-code"],
    ["/text-similarity-checker", "Text Similarity Checker", "fas fa-copy"],
    ["/text-to-emoji-converter", "Text to Emoji Converter", "fas fa-smile"],
    ["/image-to-base64-converter", "Image to Base64 Converter", "fas fa-image"],
    ["/color-palette-extractor", "Color Palette Extractor", "fas fa-palette"],
    ["/favicon-generator", "Favicon Generator", "fas fa-icons"],
    ["/image-resizer", "Image Resizer", "fas fa-expand-arrows-alt"],
    ["/image-to-grayscale", "Image to Grayscale", "fas fa-adjust"],
    ["/image-cropper", "Image Cropper", "fas fa-crop"],
    ["/image-rotator", "Image Rotator", "fas fa-sync-alt"],
    ["/pixel-art-generator", "Pixel Art Generator", "fas fa-th"],
    ["/image-to-ascii-art", "Image to ASCII Art", "fas fa-font"],
    ["/watermark-tool", "Watermark Tool", "fas fa-stamp"],
    ["/image-border-generator", "Image Border Generator", "fas fa-border-all"],
    ["/image-brightness-adjuster", "Image Brightness Adjuster", "fas fa-sun"],
    ["/image-contrast-adjuster", "Image Contrast Adjuster", "fas fa-sliders-h"],
    ["/image-blur-tool", "Image Blur Tool", "fas fa-cloud"],
    ["/image-sepia-filter", "Image Sepia Filter", "fas fa-camera-retro"],
    ["/image-flip-tool", "Image Flip Tool", "fas fa-exchange-alt"],
    ["/image-to-hex-color-extractor", "Image to Hex Color Extractor", "fas fa-eye-dropper"],
    ["/image-to-svg-converter-simple", "Image to SVG Converter (Simple)", "fas fa-vector-square"],
    ["/image-noise-generator", "Image Noise Generator", "fas fa-snowflake"],
    ["/image-posterize-tool", "Image Posterize Tool", "fas fa-paint-roller"],
    ["/image-transparency-tool", "Image Transparency Tool", "fas fa-eraser"],
    ["/image-collage-maker-simple", "Image Collage Maker (Simple)", "fas fa-images"],
    ["/image-to-icon-converter", "Image to Icon Converter", "fas fa-icons"],
    ["/image-to-text-extractor-simple", "Image to Text Extractor (Simple)", "fas fa-text-height"],
    ["/gst-vat-tax-calculator", "GST/VAT Tax Calculator", "fas fa-percent"],
    ["/crypto-price-tracker", "Crypto Price Tracker", "fab fa-bitcoin"],
    ["/percentage-calculator", "Percentage Calculator", "fas fa-percentage"],
    ["/discount-calculator", "Discount Calculator", "fas fa-tag"],
    ["/tip-calculator", "Tip Calculator", "fas fa-coins"],
    ["/compound-interest-calculator", "Compound Interest Calculator", "fas fa-chart-line"],
    ["/loan-repayment-calculator", "Loan Repayment Calculator", "fas fa-hand-holding-usd"],
    ["/savings-goal-calculator", "Savings Goal Calculator", "fas fa-piggy-bank"],
    ["/budget-planner-simple", "Budget Planner (Simple)", "fas fa-wallet"],
    ["/time-value-of-money-calculator", "Time Value of Money Calculator", "fas fa-clock"],
    ["/profit-margin-calculator", "Profit Margin Calculator", "fas fa-chart-bar"],
    ["/tax-bracket-estimator-simple", "Tax Bracket Estimator (Simple)", "fas fa-file-invoice-dollar"],
    ["/payroll-calculator", "Payroll Calculator", "fas fa-money-check-alt"],
    ["/break-even-point-calculator", "Break-Even Point Calculator", "fas fa-balance-scale"],
    ["/investment-return-calculator", "Investment Return Calculator", "fas fa-arrow-up"],
    ["/time-duration-calculator", "Time Duration Calculator", "fas fa-hourglass-half"],
    ["/fuel-cost-calculator", "Fuel Cost Calculator", "fas fa-gas-pump"],
    ["/rental-yield-calculator", "Rental Yield Calculator", "fas fa-home"],
    ["/depreciation-calculator", "Depreciation Calculator", "fas fa-arrow-down"],
    ["/inflation-calculator-simple", "Inflation Calculator (Simple)", "fas fa-chart-area"],
    ["/net-worth-calculator", "Net Worth Calculator", "fas fa-money-bill-wave"],
    ["/retirement-savings-calculator", "Retirement Savings Calculator", "fas fa-piggy-bank"],
    ["/random-joke-generator", "Random Joke Generator", "fas fa-laugh"],
    ["/would-you-rather-generator", "Would You Rather Generator", "fas fa-question"],
    ["/random-quote-generator", "Random Quote Generator", "fas fa-quote-left"],
    ["/personality-quiz-maker-simple", "Personality Quiz Maker (Simple)", "fas fa-user-check"],
    ["/random-number-generator", "Random Number Generator", "fas fa-dice"],
    ["/magic-8-ball-simulator", "Magic 8-Ball Simulator", "fas fa-magic"],
    ["/random-color-generator", "Random Color Generator", "fas fa-palette"],
    ["/emoji-story-generator", "Emoji Story Generator", "fas fa-smile"],
    ["/random-team-generator", "Random Team Generator", "fas fa-users"],
    ["/dice-roller", "Dice Roller", "fas fa-dice-six"],
    ["/coin-flipper", "Coin Flipper", "fas fa-coins"],
    ["/random-song-lyric-generator", "Random Song Lyric Generator", "fas fa-music"],
    ["/truth-or-dare-generator", "Truth or Dare Generator", "fas fa-gamepad"],
    ["/random-animal-generator", "Random Animal Generator", "fas fa-paw"],
    ["/pickup-line-generator", "Pickup Line Generator", "fas fa-heart"],
    ["/random-movie-quote-generator", "Random Movie Quote Generator", "fas fa-film"],
    ["/superhero-name-generator", "Superhero Name Generator", "fas fa-mask"],
    ["/riddle-generator", "Riddle Generator", "fas fa-question-circle"],
    ["/random-fact-generator", "Random Fact Generator", "fas fa-lightbulb"],
    ["/nickname-generator", "Nickname Generator", "fas fa-user-tag"],
    ["/random-trivia-question", "Random Trivia Question", "fas fa-brain"],
    ["/random-country-generator", "Random Country Generator", "fas fa-globe-americas"],
    ["/random-recipe-generator", "Random Recipe Generator", "fas fa-utensils"],
    ["/pomodoro-timer", "Pomodoro Timer", "fas fa-stopwatch"],
    ["/to-do-list-maker", "To-Do List Maker", "fas fa-list-check"],
    ["/countdown-timer", "Countdown Timer", "fas fa-hourglass-end"],
    ["/habit-tracker-simple", "Habit Tracker (Simple)", "fas fa-check-square"],
    ["/meeting-agenda-generator", "Meeting Agenda Generator", "fas fa-clipboard-list"],
    ["/random-decision-maker", "Random Decision Maker", "fas fa-random"],
    ["/daily-goal-setter", "Daily Goal Setter", "fas fa-bullseye"],
    ["/word-per-minute-calculator", "Word Per Minute (WPM) Calculator", "fas fa-tachometer-alt"],
    ["/sticky-note-simulator", "Sticky Note Simulator", "fas fa-sticky-note"],
    ["/email-subject-line-generator", "Email Subject Line Generator", "fas fa-envelope-open-text"],
    ["/file-name-generator", "File Name Generator", "fas fa-file-alt"],
    ["/random-priority-sorter", "Random Priority Sorter", "fas fa-sort-amount-up"],
    ["/meeting-duration-calculator", "Meeting Duration Calculator", "fas fa-clock"],
    ["/task-deadline-calculator", "Task Deadline Calculator", "fas fa-calendar-alt"],
    ["/random-schedule-generator", "Random Schedule Generator", "fas fa-calendar-day"],
    ["/word-goal-tracker", "Word Goal Tracker", "fas fa-pen-alt"],
    ["/focus-mode-toggle", "Focus Mode Toggle", "fas fa-eye-slash"],
    ["/random-brainstorm-idea-generator", "Random Brainstorm Idea Generator", "fas fa-lightbulb"],
    ["/progress-bar-generator", "Progress Bar Generator", "fas fa-tasks"],
    ["/meeting-cost-calculator", "Meeting Cost Calculator", "fas fa-dollar-sign"],
    ["/sleep-cycle-calculator", "Sleep Cycle Calculator", "fas fa-bed"],
    ["/flashcard-maker", "Flashcard Maker", "fas fa-address-card"],
    ["/grade-calculator", "Grade Calculator", "fas fa-calculator"],
    ["/math-equation-solver-simple", "Math Equation Solver (Simple)", "fas fa-square-root-alt"],
    ["/spelling-checker-simple", "Spelling Checker (Simple)", "fas fa-spell-check"],
    ["/citation-generator", "Citation Generator", "fas fa-quote-right"],
    ["/vocabulary-quiz-generator", "Vocabulary Quiz Generator", "fas fa-book-open"],
    ["/times-table-generator", "Times Table Generator", "fas fa-table"],
    ["/random-history-fact", "Random History Fact", "fas fa-landmark"],
    ["/periodic-table-reference", "Periodic Table Reference", "fas fa-atom"],
    ["/essay-outline-generator", "Essay Outline Generator", "fas fa-file-alt"],
    ["/math-fraction-simplifier", "Math Fraction Simplifier", "fas fa-divide"],
    ["/random-science-fact", "Random Science Fact", "fas fa-flask"],
    ["/word-scramble-generator", "Word Scramble Generator", "fas fa-random"],
    ["/reading-time-estimator", "Reading Time Estimator", "fas fa-clock"],
    ["/number-to-words-converter", "Number to Words Converter", "fas fa-sort-numeric-up"],
    ["/random-book-title-generator", "Random Book Title Generator", "fas fa-book"],
    ["/math-percentage-increase-decrease", "Math Percentage Increase/Decrease", "fas fa-percentage"],
    ["/study-timer", "Study Timer", "fas fa-stopwatch"],
    ["/random-writing-prompt", "Random Writing Prompt", "fas fa-pen"],
    ["/simple-calculator", "Simple Calculator", "fas fa-plus"],
    ["/random-poem-generator", "Random Poem Generator", "fas fa-feather-alt"],
    ["/html-encoder-decoder", "HTML Encoder/Decoder", "fas fa-file-code"],
    ["/css-minifier", "CSS Minifier", "fas fa-compress"],
    ["/base64-encoder-decoder", "Base64 Encoder/Decoder", "fas fa-lock"],
    ["/javascript-beautifier", "JavaScript Beautifier", "fab fa-js"],
    ["/xml-formatter", "XML Formatter", "fas fa-code"],
    ["/regex-tester", "Regex Tester", "fas fa-search-plus"],
    ["/url-encoder-decoder", "URL Encoder/Decoder", "fas fa-link"],
    ["/html-color-picker", "HTML Color Picker", "fas fa-eye-dropper"],
    ["/api-tester-simple", "API Tester (Simple)", "fas fa-plug"],
    ["/timestamp-converter", "Timestamp Converter", "fas fa-clock"],
    ["/json-to-csv-converter", "JSON to CSV Converter", "fas fa-file-csv"],
    ["/css-gradient-generator", "CSS Gradient Generator", "fas fa-palette"],
    ["/html-table-generator", "HTML Table Generator", "fas fa-table"],
    ["/code-diff-checker", "Code Diff Checker", "fas fa-not-equal"],
    ["/random-ip-generator", "Random IP Generator", "fas fa-network-wired"],
    ["/sql-formatter", "SQL Formatter", "fas fa-database"],
    ["/hex-to-rgb-converter", "Hex to RGB Converter", "fas fa-palette"],
    ["/json-validator", "JSON Validator", "fas fa-check-circle"],
    ["/random-password-strength-checker", "Random Password Strength Checker", "fas fa-shield-alt"],
    ["/css-flexbox-generator", "CSS Flexbox Generator", "fas fa-th-large"],
    ["/html-previewer", "HTML Previewer", "fas fa-eye"],
    ["/code-indenter", "Code Indenter", "fas fa-align-left"],
    ["/css-triangle-generator", "CSS Triangle Generator", "fas fa-caret-up"],
    ["/css-shadow-generator", "CSS Shadow Generator", "fas fa-square"],
    ["/random-hash-generator", "Random Hash Generator", "fas fa-hashtag"],
    ["/sql-query-builder-simple", "SQL Query Builder (Simple)", "fas fa-database"],
    ["/lorem-ipsum-to-html", "Lorem Ipsum to HTML", "fas fa-file-code"]
];

// Pick `count` different tools at random, seeded by this page's URL, so each
// tool page shows a different set of 4 in its "Explore More Free Tools" strip
// while the same page always shows the same set (22 Nov 2026 — the strip used
// to show the same fixed 4 tools on every page). Excludes the current page.
function pickRelatedTools(cleanUrl, count) {
    let seed = 2166136261;
    for (let i = 0; i < cleanUrl.length; i++) {
        seed ^= cleanUrl.charCodeAt(i);
        seed = Math.imul(seed, 16777619);
    }
    let s = seed >>> 0;
    const rand = () => {
        s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
        return s / 4294967296;
    };
    const pool = ALL_TOOLS.filter(t => t[0] !== cleanUrl);
    for (let i = pool.length - 1; i > 0; i--) {
        const j = Math.floor(rand() * (i + 1));
        const tmp = pool[i]; pool[i] = pool[j]; pool[j] = tmp;
    }
    return pool.slice(0, count).map(t => ({ url: t[0], title: t[1], icon: t[2] }));
}

function trackAndEnhanceToolPage() {
    const pathname = window.location.pathname.toLowerCase();
    const excluded = ["/", "/index.html", "/about-us", "/contact-us", "/privacy-policy", "/terms-of-service", "/disclaimer", "/faq", "/blog", "/tutorials", "/documentation", "/help-center", "/contact-support", "/status", "/feedback", "/login", "/signup", "/forgot-password", "/reset-password", "/profile"];
    if (excluded.includes(pathname) || !/^\/[a-z0-9-]+(\.html)?$/i.test(pathname)) return;

    const cleanUrl = pathname.replace(/\.html$/, "");
    const h1 = document.querySelector("h1");
    const title = h1 ? h1.textContent.trim() : document.title.split(":")[0].trim();

    // Static 4-column vertical tool directory is now rendered directly in each tool page template.
    return;
}

let authStatusPromise = null;
async function checkAuthStatusCached() {
    if (!authStatusPromise) {
        authStatusPromise = window.checkAuthStatus ? window.checkAuthStatus() : Promise.resolve(false);
    }
    return authStatusPromise;
}

async function waitForAuthReady(maxAttempts = 10, delay = 50) {
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        if (window.authReady) return true;
        await new Promise(resolve => setTimeout(resolve, delay));
    }
    return false;
}

document.addEventListener("DOMContentLoaded", async () => {
    const headerPlaceholder = document.getElementById("header-placeholder");
    const footerPlaceholder = document.getElementById("footer-placeholder");
    const loadPromises = [];

    if (headerPlaceholder && !headerPlaceholder.innerHTML.trim()) {
        loadPromises.push(loadHTML("/header.html", "header-placeholder", initializeHeaderScripts));
    } else {
        initializeHeaderScripts();
    }

    if (footerPlaceholder && !footerPlaceholder.innerHTML.trim()) {
        loadPromises.push(loadHTML("/footer.html", "footer-placeholder", initializeFooterScripts));
    } else {
        initializeFooterScripts();
    }

    initializeHomepageDiscovery();
    trackAndEnhanceToolPage();

    await waitForAuthReady();
    loadPromises.push(checkAuthStatusCached());

    await Promise.all(loadPromises.map(p => p.catch(() => null)));

    if (typeof window.updateHeader === "function") {
        await window.updateHeader();
    }
});
