import { useEffect } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { loadPortalSession } from '../../auth/session';
import { useLegacyScreen } from '../../legacy/useLegacyScreen';

export default function PickingPromotionsPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const session = loadPortalSession();
  const isAdmin = Boolean(session && session.role === 'admin');
  useLegacyScreen(isAdmin ? 'view-promotions' : 'view-home');
  useEffect(() => {
    if (!isAdmin) {
      navigate('/picking', { replace: true });
      return;
    }
    if (location.pathname === '/picking/promotions') {
      navigate('/picking/data-analysis', { replace: true });
    }
  }, [isAdmin, location.pathname, navigate]);
  return null;
}
