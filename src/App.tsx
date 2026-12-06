/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { Suspense, lazy } from 'react';
import { BrowserRouter as Router, Routes, Route } from 'react-router-dom';
import Layout from './components/Layout';
import Home from './pages/Home';

const About = lazy(() => import('./pages/About'));
const Services = lazy(() => import('./pages/Services'));
const HowItWorks = lazy(() => import('./pages/HowItWorks'));
const Pricing = lazy(() => import('./pages/Pricing'));
const FAQ = lazy(() => import('./pages/FAQ'));
const Contact = lazy(() => import('./pages/Contact'));
const Terms = lazy(() => import('./pages/Terms'));
const Privacy = lazy(() => import('./pages/Privacy'));
const CookiePolicy = lazy(() => import('./pages/CookiePolicy'));
const Refund = lazy(() => import('./pages/Refund'));
const SLA = lazy(() => import('./pages/SLA'));
const Disclaimer = lazy(() => import('./pages/Disclaimer'));
const MyAccount = lazy(() => import('./pages/MyAccount'));
const GDPR = lazy(() => import('./pages/GDPR'));
const NHSStandards = lazy(() => import('./pages/NHSStandards'));
const Safeguarding = lazy(() => import('./pages/Safeguarding'));
const AuditorVerification = lazy(() => import('./pages/AuditorVerification'));
const AdminLogin = lazy(() => import('./pages/admin/AdminLogin'));
const AdminDashboard = lazy(() => import('./pages/admin/AdminDashboard'));

export default function App() {
  return (
    <Router>
      <Suspense fallback={<div className="min-h-screen bg-[#f8f9fa]" />}>
        <Routes>
          <Route path="/admin" element={<AdminLogin />} />
          <Route path="/admin/dashboard" element={<AdminDashboard />} />

          <Route path="/" element={<Layout />}>
            <Route index element={<Home />} />
            <Route path="about" element={<About />} />
            <Route path="services" element={<Services />} />
            <Route path="how-it-works" element={<HowItWorks />} />
            <Route path="pricing" element={<Pricing />} />
            <Route path="faq" element={<FAQ />} />
            <Route path="contact" element={<Contact />} />
            <Route path="terms" element={<Terms />} />
            <Route path="privacy" element={<Privacy />} />
            <Route path="cookies" element={<CookiePolicy />} />
            <Route path="refund" element={<Refund />} />
            <Route path="sla" element={<SLA />} />
            <Route path="disclaimer" element={<Disclaimer />} />
            <Route path="account" element={<MyAccount />} />
            <Route path="my-account" element={<MyAccount />} />
            <Route path="login" element={<MyAccount />} />
            <Route path="signin" element={<MyAccount />} />
            <Route path="gdpr" element={<GDPR />} />
            <Route path="nhs-standards" element={<NHSStandards />} />
            <Route path="safeguarding" element={<Safeguarding />} />
            <Route path="auditor-verification" element={<AuditorVerification />} />
          </Route>
        </Routes>
      </Suspense>
    </Router>
  );
}
