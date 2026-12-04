use sea_orm::entity::prelude::*;

/// Something going wrong reading one series of a metric on a host. The series is
/// its rows in `metric_error_series`.
#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "metric_errors")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i64,
    pub host_id: String,
    /// The metric's full name, `postgres.lag`.
    pub metric: String,
    pub message: String,
    /// When it first said this.
    pub since: DateTimeUtc,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
