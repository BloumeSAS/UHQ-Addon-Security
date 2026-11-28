import { defineConfig } from 'vite';

// SDK navigateur (sdk.js) : script autonome IIFE écrit dans public/ — le build de l'app le copie à la racine de dist/ (…/addon-proxy/security/sdk.js).
// Construit AVANT l'app : le build embarqué du panel ajoute --base à la DERNIÈRE commande du script "build".
export default defineConfig({
  build: {
    outDir: 'public',
    emptyOutDir: false,
    lib: { entry: 'src/sdk/index.ts', name: 'UHQSecurity', formats: ['iife'], fileName: () => 'sdk.js' },
    rollupOptions: { output: { inlineDynamicImports: true } },
    target: 'es2019',
  },
});
