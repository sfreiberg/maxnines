use sea_orm::entity::prelude::*;

/// One part of the series something is going wrong for, by where it comes among
/// the series' parts. A series with no parts has no rows.
#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "metric_error_series")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i64,
    pub error_id: i64,
    pub position: i32,
    pub value: String,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
