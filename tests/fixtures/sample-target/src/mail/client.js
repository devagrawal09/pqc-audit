'use strict';

// Sends delivery notifications through ExampleMail, a made-up email provider.
async function sendNotification(to, subject, body) {
  const response = await fetch('https://api.examplemail.example/v1/messages', {
    method: 'POST',
    headers: { authorization: `Bearer ${process.env.EXAMPLEMAIL_TOKEN}`, 'content-type': 'application/json' },
    body: JSON.stringify({ to, subject, body }),
  });
  if (!response.ok) throw new Error(`ExampleMail returned ${response.status}`);
}

module.exports = { sendNotification };
