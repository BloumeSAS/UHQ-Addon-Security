import { Route, Routes } from 'react-router-dom';
import { AddonProvider } from './context';
import MySecurity from './pages/MySecurity';
import Admin from './pages/Admin';

/**
 *   /       → sécurité du compte (mes appareils, mes connexions, test du navigateur)
 *   /admin  → événements, appareils, bannissements (admin) — les RÉGLAGES sont dans le panel (Paramètres → Extensions)
 */
export default function App() {
  return (
    <AddonProvider>
      <Routes>
        <Route path="/admin" element={<Admin />} />
        <Route path="*" element={<MySecurity />} />
      </Routes>
    </AddonProvider>
  );
}
