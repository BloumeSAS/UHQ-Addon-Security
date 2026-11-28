import { defineConfig } from 'vite';

// SDK navigateur (sdk.js) : script autonome IIFE, servi à la racine de l'addon (…/addon-proxy/security/sdk.js).
export default defineConfig({
  build: {
    outDir: 'dist',
    emptyOutDir: false,
    lib: { entry: 'src/sdk/index.ts', name: 'UHQSecurity', formats: ['iife'], fileName: () => 'sdk.js' },
    rollupOptions: { output: { inlineDynamicImports: true } },
    target: 'es2019',
  },
});
