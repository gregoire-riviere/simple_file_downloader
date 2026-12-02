(function () {
  function initSearch() {
    var input = document.querySelector("[data-file-search]");
    if (!input) {
      return;
    }

    var status = document.querySelector("[data-file-search-status]");
    var empty = document.querySelector("[data-file-search-empty]");

    function normalize(value) {
      return (value || "").toLowerCase().trim();
    }

    function filterFiles() {
      var query = normalize(input.value);
      var items = Array.prototype.slice.call(document.querySelectorAll(".file-item"));
      var visible = 0;

      items.forEach(function (item) {
        var name = normalize(item.getAttribute("data-file-name") || item.textContent);
        var show = query === "" || name.indexOf(query) !== -1;
        item.hidden = !show;

        if (show) {
          visible += 1;
        }
      });

      if (status) {
        if (query === "") {
          status.textContent = items.length + " fichier(s)";
        } else {
          status.textContent = visible + " / " + items.length + " fichier(s)";
        }
      }

      if (empty) {
        empty.hidden = visible > 0;
      }
    }

    input.addEventListener("input", filterFiles);
    filterFiles();
  }

  var explorer = document.querySelector("[data-explorer]");
  if (!explorer) {
    initSearch();
    return;
  }

  var status = explorer.querySelector("[data-explorer-status]");
  var retry = explorer.querySelector("[data-explorer-retry]");

  function loadExplorer() {
    status.textContent = "Chargement du dossier...";
    retry.hidden = true;
    fetch(explorer.getAttribute("data-url"), { credentials: "same-origin" })
      .then(function (response) {
        if (response.redirected) {
          window.location.assign(response.url);
          return null;
        }
        if (!response.ok) {
          throw new Error("Impossible de charger le dossier");
        }
        return response.text();
      })
      .then(function (html) {
        if (html !== null) {
          explorer.innerHTML = html;
          initSearch();
        }
      })
      .catch(function () {
        status.textContent = "Impossible de charger ce dossier.";
        retry.hidden = false;
      });
  }

  retry.addEventListener("click", loadExplorer);
  loadExplorer();
})();
