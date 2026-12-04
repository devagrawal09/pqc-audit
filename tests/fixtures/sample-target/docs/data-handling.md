# Data handling

- Shipment records hold recipient names, postal addresses and phone numbers. They are kept for 7 years.
- Session tokens last one hour.
- The nightly shipment export is encrypted for the carrier partner and uploaded to the partner's object storage bucket.
- Delivery notifications, which include the recipient's name and address, are sent through ExampleMail.
