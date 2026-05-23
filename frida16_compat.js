// Frida-17 compat shim: polyfill the Frida-16 static helpers that many
// codeshare scripts still rely on. Safe to run on Frida 17+ — every
// polyfill is gated on the symbol being missing.

(function () {
  // Module.enumerateSymbolsSync(name) → instance method now
  if (typeof Module.enumerateSymbolsSync === 'undefined') {
    Module.enumerateSymbolsSync = function (name) {
      const m = Process.findModuleByName(name);
      return m ? m.enumerateSymbols() : [];
    };
  }

  // Module.enumerateExportsSync(name) → instance method now
  if (typeof Module.enumerateExportsSync === 'undefined') {
    Module.enumerateExportsSync = function (name) {
      const m = Process.findModuleByName(name);
      return m ? m.enumerateExports() : [];
    };
  }

  // Module.enumerateImportsSync(name) → instance method now
  if (typeof Module.enumerateImportsSync === 'undefined') {
    Module.enumerateImportsSync = function (name) {
      const m = Process.findModuleByName(name);
      return m ? m.enumerateImports() : [];
    };
  }

  // Module.enumerateRangesSync(name, protection) → instance method now
  if (typeof Module.enumerateRangesSync === 'undefined') {
    Module.enumerateRangesSync = function (name, protection) {
      const m = Process.findModuleByName(name);
      return m ? m.enumerateRanges(protection) : [];
    };
  }

  // Module.findBaseAddress(name) — Frida 17 still has Process equivalents
  if (typeof Module.findBaseAddress === 'undefined') {
    Module.findBaseAddress = function (name) {
      const m = Process.findModuleByName(name);
      return m ? m.base : null;
    };
  }

  // Module.getBaseAddress(name)
  if (typeof Module.getBaseAddress === 'undefined') {
    Module.getBaseAddress = function (name) {
      const m = Process.findModuleByName(name);
      if (!m) throw new Error("module not found: " + name);
      return m.base;
    };
  }

  // Module.findExportByName(moduleName, symbolName)
  // Frida 17 moved this to the Module instance; here we re-create the static.
  const _origFE = Module.findExportByName;
  if (!_origFE || _origFE.length < 2) {
    Module.findExportByName = function (moduleName, symbolName) {
      if (!moduleName) {
        for (const m of Process.enumerateModules()) {
          try { const a = m.findExportByName(symbolName); if (a) return a; }
          catch (e) {}
        }
        return null;
      }
      const m = Process.findModuleByName(moduleName);
      return m ? m.findExportByName(symbolName) : null;
    };
  }

  // Module.getExportByName(moduleName, symbolName)
  if (typeof Module.getExportByName === 'undefined' ||
      Module.getExportByName.length < 2) {
    Module.getExportByName = function (moduleName, symbolName) {
      const addr = Module.findExportByName(moduleName, symbolName);
      if (!addr) throw new Error("export not found: " + symbolName);
      return addr;
    };
  }
})();
