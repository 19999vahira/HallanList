import { useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { loadPortalSession } from '../../auth/session';
import { useLegacyScreen } from '../../legacy/useLegacyScreen';

export default function PickingPromotionsPage() {
  const navigate = useNavigate();
  const session = loadPortalSession();
  const isAdmin = Boolean(session && session.role === 'admin');
  useLegacyScreen(isAdmin ? 'view-promotions' : 'view-home');
  useEffect(() => {
    if (!isAdmin) navigate('/picking', { replace: true });
  }, [isAdmin, navigate]);
  return null;
}
