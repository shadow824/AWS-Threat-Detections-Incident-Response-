# Member 4 Athena queries

The Terraform module registers four named queries in Member 1's existing audit database
and workgroup. Query SQL is kept in the module resource definitions so the deployed
named-query text and Terraform lifecycle remain together. Execute queries from Athena
only after confirming the CloudTrail table has data; no query execution is triggered by
`terraform apply`.
