import StaffLoginPage from './screens/login.jsx';
import StaffOtpPage from './screens/otp.jsx';
import StaffForgotPage from './screens/forgot.jsx';
import StaffHolidayPage from './screens/holiday.jsx';
import StaffHolidayFormPage from './screens/holiday-form.jsx';
import StaffHrAdminPage from './screens/hr-admin.jsx';

export const staffRoutes = [
  { path: '/staff', viewId: 'view-login', Page: StaffLoginPage },
  { path: '/staff/verify', viewId: 'view-otp', Page: StaffOtpPage },
  { path: '/staff/forgot', viewId: 'view-forgot', Page: StaffForgotPage },
  { path: '/staff/holiday', viewId: 'view-holiday', Page: StaffHolidayPage },
  { path: '/staff/holiday/request', viewId: 'view-holiday-form', Page: StaffHolidayFormPage },
  { path: '/staff/hr', viewId: 'view-hr-admin', Page: StaffHrAdminPage },
];
