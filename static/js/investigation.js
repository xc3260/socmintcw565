document.addEventListener("DOMContentLoaded", function () {
    const form = document.querySelector(".panel form");
    const resultsBox = document.querySelector(".results-box");

    if (form && resultsBox) {
        form.addEventListener("submit", function (e) {
            // Check if it is the run investigation form
            const targetInput = document.getElementById("target");
            if (!targetInput || !targetInput.value) return;

            e.preventDefault(); // Pause form submit to render live loader
            
            // Render mock scrolling console inside the results-box
            resultsBox.innerHTML = "";
            const consolePre = document.createElement("pre");
            consolePre.style.color = "#00c8ff";
            consolePre.style.margin = "0";
            resultsBox.appendChild(consolePre);

            const logs = [
                "[SYSTEM] Bootstrapping OSINT engines...",
                "[SYSTEM] Loading Sherlock search parameters...",
                "[SYSTEM] Accessing HaveIBeenPwned API Connectors...",
                "[SHODAN] Establishing node sockets mapping...",
                `[RESOLVER] Interrogating target identifier: "${targetInput.value}"`,
                "[ENGINE] Commencing profile scans across 150 networks...",
                "  - Querying GitHub profiles database...",
                "  - Querying Reddit profiles database...",
                "  - Querying Telegram target handles...",
                "  - Querying Breach compilations indices...",
                "[SYSTEM] Aggregating scan reports payload..."
            ];

            let logIndex = 0;
            function printLog() {
                if (logIndex < logs.length) {
                    consolePre.innerText += logs[logIndex] + "\n";
                    resultsBox.scrollTop = resultsBox.scrollHeight;
                    logIndex++;
                    setTimeout(printLog, 200); // Fast scroll
                } else {
                    // Submit actual form post
                    form.submit();
                }
            }

            printLog();
        });
    }
});
